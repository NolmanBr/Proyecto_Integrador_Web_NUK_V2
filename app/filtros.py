"""Filtros de lista blanca, búsqueda y paginación compartidos por las listas de reportes."""
import re

from flask import request

from .extensions import db
from .models import CATEGORIAS, ESTADOS, Reporte

POR_PAGINA = 20  # T-22: las listas nunca cargan todo de una vez.
PAGINA_MAXIMA = 1000  # T-22: 20 000 reportes; un número mayor no tiene uso legítimo.
LONGITUD_MAXIMA_BUSQUEDA = 100  # T-07: q limitado a 100 caracteres.

# T-07 / T-22: page solo acepta de 1 a 4 dígitos. Evita negativos, texto y números enormes
# que harían un OFFSET gigante (en SQLite, un entero mayor de 64 bits da error 500).
_PATRON_PAGINA = re.compile(r"^\d{1,4}$")


def pagina_valida() -> int:
    """?page= como entero positivo entre 1 y PAGINA_MAXIMA; cualquier otro valor → 1."""
    valor = request.args.get("page", "")
    if not _PATRON_PAGINA.fullmatch(valor):
        return 1
    return min(max(int(valor), 1), PAGINA_MAXIMA)


def filtros_validos() -> dict:
    """Lee ?estado=, ?categoria= y ?q= y devuelve solo valores permitidos.

    T-07: estado y categoría se comparan con la lista blanca; un valor desconocido se
    ignora (no llega a la consulta). q se recorta (strip) y se corta a 100 caracteres.
    """
    filtros = {}
    estado = request.args.get("estado", "")
    categoria = request.args.get("categoria", "")
    if estado in ESTADOS:
        filtros["estado"] = estado
    if categoria in CATEGORIAS:
        filtros["categoria"] = categoria
    q = request.args.get("q", "").strip()[:LONGITUD_MAXIMA_BUSQUEDA]
    if q:
        filtros["q"] = q
    return filtros


def escapar_comodines(texto: str) -> str:
    """T-07 / A05: escapa \\, % y _ para que el texto del usuario se busque literal en LIKE
    (un "%" del usuario no debe funcionar como "cualquier cosa")."""
    return texto.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def paginar_reportes(consulta, filtros: dict):
    """Aplica los filtros con el ORM (parámetros ligados) y pagina de 20 en 20.

    La consulta base que recibe ya viene restringida (en /reportes, al dueño); los filtros
    solo agregan condiciones AND, nunca amplían el conjunto (H-01).
    """
    # T-07: filter_by con claves fijas del código y valores ya validados contra la lista blanca.
    columnas = {clave: filtros[clave] for clave in ("estado", "categoria") if clave in filtros}
    consulta = consulta.filter_by(**columnas)
    if "q" in filtros:
        # T-07 / A05: ilike del ORM. El patrón "%...%" es el VALOR de un parámetro ligado
        # (nunca se pega al SQL) y los comodines del usuario van escapados con ESCAPE '\'.
        patron = "%" + escapar_comodines(filtros["q"]) + "%"
        consulta = consulta.where(Reporte.titulo.ilike(patron, escape="\\"))
    consulta = consulta.order_by(Reporte.creado_en.desc(), Reporte.id.desc())
    return db.paginate(
        consulta,
        page=pagina_valida(),
        per_page=POR_PAGINA,
        max_per_page=POR_PAGINA,
        error_out=False,
    )
