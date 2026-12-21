"""Modelos de datos. Solo ORM (SQLAlchemy); nada de SQL armado con texto (T-07)."""
from datetime import datetime, timezone

from flask_login import UserMixin
from sqlalchemy import event

from .extensions import db

ROLES = ("residente", "admin")
ESTADOS = ("abierto", "en_proceso", "cerrado")
# T-07: lista cerrada de categorías; cualquier otro valor se rechaza en el formulario.
CATEGORIAS = ("plomeria", "electricidad", "ruido", "areas_comunes", "seguridad", "otro")

# T-05 / H-02: únicas transiciones de estado permitidas. "cerrado" es final
# (los reportes no se borran ni se reabren, se cierran).
TRANSICIONES = {
    "abierto": frozenset({"en_proceso"}),
    "en_proceso": frozenset({"cerrado"}),
    "cerrado": frozenset(),
}


def transicion_valida(actual: str, nuevo: str) -> bool:
    return nuevo in TRANSICIONES.get(actual, frozenset())


def ahora_utc() -> datetime:
    """Fecha y hora UTC del servidor (sin zona, para guardar igual en SQLite y PostgreSQL)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Usuario(UserMixin, db.Model):
    __tablename__ = "usuarios"

    id = db.Column(db.Integer, primary_key=True)
    correo = db.Column(db.String(254), unique=True, nullable=False, index=True)
    nombre = db.Column(db.String(100), nullable=False)
    apartamento = db.Column(db.String(20), nullable=False)
    telefono = db.Column(db.String(30), nullable=True)
    # T-01: solo el hash Argon2id; la contraseña nunca se guarda.
    password_hash = db.Column(db.String(255), nullable=False)
    rol = db.Column(db.String(20), nullable=False, default="residente")
    activo = db.Column(db.Boolean, nullable=False, default=True)
    # T-01 / T-23 / H-03: contador de fallos y bloqueo temporal guardados en la BD
    # (no dependen del almacenamiento en memoria del limitador, T-28).
    intentos_fallidos = db.Column(db.Integer, nullable=False, default=0)
    bloqueado_hasta = db.Column(db.DateTime, nullable=True)
    creado_en = db.Column(db.DateTime, nullable=False, default=ahora_utc)

    __table_args__ = (
        db.CheckConstraint("rol IN ('residente', 'admin')", name="ck_usuarios_rol"),
    )

    reportes = db.relationship("Reporte", back_populates="usuario", lazy="dynamic")

    @property
    def is_active(self) -> bool:  # Flask-Login
        # T-25: una cuenta desactivada no puede iniciar ni mantener sesión.
        return bool(self.activo)

    def esta_bloqueado(self) -> bool:
        return self.bloqueado_hasta is not None and self.bloqueado_hasta > ahora_utc()


class Reporte(db.Model):
    """Reporte de incidencia. Se cierra, nunca se borra."""

    __tablename__ = "reportes"

    id = db.Column(db.Integer, primary_key=True)
    usuario_id = db.Column(db.Integer, db.ForeignKey("usuarios.id"), nullable=False, index=True)
    titulo = db.Column(db.String(120), nullable=False)
    categoria = db.Column(db.String(50), nullable=False)
    descripcion = db.Column(db.String(2000), nullable=False)
    estado = db.Column(db.String(20), nullable=False, default="abierto")
    solucion = db.Column(db.String(2000), nullable=True)
    creado_en = db.Column(db.DateTime, nullable=False, default=ahora_utc)
    actualizado_en = db.Column(db.DateTime, nullable=False, default=ahora_utc, onupdate=ahora_utc)

    __table_args__ = (
        db.CheckConstraint(
            "estado IN ('abierto', 'en_proceso', 'cerrado')", name="ck_reportes_estado"
        ),
    )

    usuario = db.relationship("Usuario", back_populates="reportes")
    comentarios = db.relationship("Comentario", back_populates="reporte", lazy="dynamic")
    historial = db.relationship(
        "HistorialEstado", back_populates="reporte", lazy="dynamic", order_by="HistorialEstado.id"
    )


class Comentario(db.Model):
    """Comentario de seguimiento de un reporte (sin edición ni borrado, T-14)."""

    __tablename__ = "comentarios"

    id = db.Column(db.Integer, primary_key=True)
    reporte_id = db.Column(db.Integer, db.ForeignKey("reportes.id"), nullable=False, index=True)
    usuario_id = db.Column(db.Integer, db.ForeignKey("usuarios.id"), nullable=False, index=True)
    texto = db.Column(db.String(1000), nullable=False)
    creado_en = db.Column(db.DateTime, nullable=False, default=ahora_utc)

    reporte = db.relationship("Reporte", back_populates="comentarios")
    usuario = db.relationship("Usuario")


class HistorialEstado(db.Model):
    """Registro de cada cambio de estado de un reporte.

    T-13 (Repudio): deja evidencia de QUIÉN cambió el estado, de qué a qué y cuándo
    (fecha UTC del servidor), para que un administrador no pueda negar un cambio o un cierre.
    Solo inserción: ninguna ruta lo edita ni lo borra, y el ORM lo impide (ver más abajo).
    """

    __tablename__ = "historial_estado"

    id = db.Column(db.Integer, primary_key=True)
    reporte_id = db.Column(db.Integer, db.ForeignKey("reportes.id"), nullable=False, index=True)
    # Quién hizo el cambio: siempre current_user.id del administrador, nunca del formulario.
    usuario_id = db.Column(db.Integer, db.ForeignKey("usuarios.id"), nullable=False, index=True)
    estado_anterior = db.Column(db.String(20), nullable=False)
    estado_nuevo = db.Column(db.String(20), nullable=False)
    # T-13: la fecha la pone el servidor; no viene del cliente.
    creado_en = db.Column(db.DateTime, nullable=False, default=ahora_utc)

    __table_args__ = (
        db.CheckConstraint(
            "estado_anterior IN ('abierto', 'en_proceso', 'cerrado')",
            name="ck_historial_estado_anterior",
        ),
        db.CheckConstraint(
            "estado_nuevo IN ('abierto', 'en_proceso', 'cerrado')",
            name="ck_historial_estado_nuevo",
        ),
    )

    reporte = db.relationship("Reporte", back_populates="historial")
    usuario = db.relationship("Usuario")


class HistorialInmutable(RuntimeError):
    """Se intentó modificar o borrar una fila del historial (solo se permite insertar)."""


@event.listens_for(HistorialEstado, "before_update")
@event.listens_for(HistorialEstado, "before_delete")
def _historial_solo_insercion(mapper, connection, objetivo):
    # T-13: defensa en profundidad. Aunque en el futuro alguien escriba código que edite o
    # borre una fila del historial por el ORM, la operación falla y la transacción se revierte.
    raise HistorialInmutable("historial_estado es de solo inserción.")
