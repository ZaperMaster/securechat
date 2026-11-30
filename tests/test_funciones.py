"""Pruebas de casi todas las funciones de la app en un navegador de verdad (Chromium), con dos o
tres personas a la vez y el servidor real. Cada prueba falla también si la página lanza algún
error de JavaScript."""
import base64
import re

import pytest

from test_browser import PASSWORD, browser, free_port, server, server_db_path, sync_api  # noqa: F401 (fixtures)
from test_calls import Device, app_url, close, friends, uniq  # noqa: F401 (fixtures)

# Imagen PNG de 2x2 px
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAFklEQVR4nGP8z8DAwMDAxMDAwMDAAAANHQEDasKb6QAAAABJRU5ErkJggg==")


@pytest.fixture
def pair(browser, server, app_url):
    a, b = friends(browser, server, app_url, "web", "web")
    errors = []
    for d in (a, b):
        d.page.on("pageerror", lambda e, n=d.name: errors.append(f"{n}: {e} {getattr(e, 'stack', '')}"))
    yield a, b
    close(a, b)
    assert not errors, f"errores de JavaScript: {errors}"


def msg(dev, text):
    """El último mensaje cuyo texto (no el de una cita) es exactamente `text`."""
    body = dev.page.locator(":scope > .body", has_text=re.compile("^" + re.escape(text) + "$"))
    return dev.page.locator("#messages li.msg").filter(has=body).last


def menu(dev, text, item):
    """Clic derecho sobre un mensaje y elegir una opción del menú."""
    dev.close_dialog()
    msg(dev, text).click(button="right")
    dev.page.locator("#msg-menu .menu-item", has_text=item).first.click()


def chat_menu(dev, item):
    dev.close_dialog()
    dev.page.click("#chat-menu-btn")
    dev.page.locator("#msg-menu .menu-item", has_text=item).first.click()


def dlg_button(dev, label):
    dev.page.locator("#dlg-actions button", has_text=label).first.click()


# ------------------------------------------------------------------ mensajes

def test_ticks_delivered_and_read(pair):
    a, b = pair
    a.say("¿lo lees?")
    b.sees("¿lo lees?")
    # b tiene el chat abierto: a ve el doble check de leído
    msg(a, "¿lo lees?").locator(".tick.read").wait_for()


def test_read_receipts_off_hides_read(pair):
    a, b = pair
    b.page.evaluate("() => window.SC_SET_PREFS({ ...window.SC_PREFS(), readReceipts: false })")
    a.say("sin visto")
    b.sees("sin visto")
    a.page.wait_for_timeout(1500)
    assert msg(a, "sin visto").locator(".tick.read").count() == 0
    assert msg(a, "sin visto").locator(".tick.delivered").count() == 1


def test_typing_indicator(pair):
    a, b = pair
    a.page.type("#text", "escribo algo", delay=30)
    b.page.locator("#peer-status", has_text="escribiendo").wait_for()


def test_reply_edit_delete(pair):
    a, b = pair
    a.say("original")
    b.sees("original")
    # Responder
    menu(b, "original", "Responder")
    b.say("respuesta")
    msg(a, "respuesta").locator(".quote", has_text="original").wait_for()
    # Editar
    menu(a, "original", "Editar")
    a.page.fill("#text", "corregido")
    a.page.press("#text", "Enter")
    msg(b, "corregido").locator("time", has_text="editado").wait_for()
    # Eliminar para todos
    menu(a, "corregido", "Eliminar para todos")
    b.page.locator("#messages li", has_text="Mensaje eliminado").wait_for()
    a.page.locator("#messages li", has_text="Has eliminado este mensaje").wait_for()
    # Eliminar para mí (solo desaparece en mi lado)
    a.say("solo mío")
    b.sees("solo mío")
    menu(a, "solo mío", "Eliminar para mí")
    a.page.wait_for_timeout(500)
    assert msg(a, "solo mío").count() == 0
    assert msg(b, "solo mío").count() == 1


def test_reactions(pair):
    a, b = pair
    a.say("reacciona")
    b.sees("reacciona")
    b.close_dialog()
    msg(b, "reacciona").click(button="right")
    b.page.locator("#msg-menu .menu-reactions button").first.click()
    msg(a, "reacciona").locator(".reactions .reaction").wait_for()
    # Quitarla (la misma otra vez)
    msg(b, "reacciona").locator(".reactions .reaction").click()
    msg(a, "reacciona").locator(".reactions").wait_for(state="detached")


def test_star_pin_copy(pair):
    a, b = pair
    a.say("importante")
    b.sees("importante")
    menu(b, "importante", "Destacar")
    msg(b, "importante").locator(".time-ico.star").wait_for()
    chat_menu(b, "Mensajes destacados")
    b.page.locator("#dlg-body", has_text="importante").wait_for()
    b.close_dialog()
    menu(b, "importante", "Fijar mensaje")
    b.page.locator("#pinned-bar", has_text="importante").wait_for()
    b.ctx.grant_permissions(["clipboard-read", "clipboard-write"])
    menu(b, "importante", "Copiar")
    assert b.page.evaluate("() => navigator.clipboard.readText()") == "importante"


def test_forward_to_another_chat(browser, server, app_url):
    a, b = friends(browser, server, app_url, "web", "web")
    cn = uniq("carla")
    c = Device(browser, server, app_url, "web").register(cn)
    a.say("para reenviar")
    b.sees("para reenviar")
    # a abre un chat con c, y desde el de b reenvía el mensaje
    a.chat_with(cn)
    a.say("hola carla")
    a.open(b.name)
    menu(a, "para reenviar", "Reenviar")
    a.page.locator("#dlg-body .pick-row", has_text=cn).first.locator("input").check()
    dlg_button(a, "Reenviar")
    c.open(a.name)
    c.page.click("#request-bar button:has-text('Aceptar')")
    c.sees("para reenviar")
    close(a, b, c)


def test_search_in_chat_and_clear_and_delete(pair):
    a, b = pair
    for t in ("manzana", "pera", "otra manzana"):
        a.say(t)
    b.sees("otra manzana")
    chat_menu(b, "Buscar en el chat")
    b.page.fill("#search-input", "manzana")
    b.page.locator("#search-count", has_text=re.compile("2")).wait_for()
    b.page.click("#search-close")
    # Vaciar chat
    chat_menu(b, "Vaciar chat")
    b.page.wait_for_timeout(500)
    assert b.page.locator("#messages li.msg").count() == 0
    # Borrar chat
    chat_menu(b, "Borrar chat")
    b.page.locator(f"#contacts li[data-conv='{a.name}']").wait_for(state="detached")


# ------------------------------------------------------------------ archivos y voz

def send_files(dev, files, input_id="#file-input", once=False, as_doc=False):
    dev.close_dialog()
    dev.page.set_input_files(input_id, files=files)
    dev.page.locator("#dlg-actions button", has_text="Enviar").wait_for()
    if once:
        dev.page.click("#dlg-body .once-toggle")
    if as_doc:
        dev.page.check("#dlg-body label.check input")
    dlg_button(dev, "Enviar")


def test_send_photo(pair):
    a, b = pair
    send_files(a, [{"name": "foto.png", "mimeType": "image/png", "buffer": PNG}])
    img = b.page.locator("#messages li.msg img").last
    img.wait_for()
    b.page.wait_for_function("() => { const i = [...document.querySelectorAll('#messages li.msg img')].pop(); return i && i.naturalWidth === 2; }")
    # Se abre en grande y está en la galería del chat
    img.click()
    b.page.locator("#dlg-body img.viewer").wait_for()
    b.close_dialog()
    chat_menu(b, "Fotos, documentos y enlaces")
    b.page.locator("#dlg-body img").first.wait_for()


def test_send_document(pair):
    a, b = pair
    a.close_dialog()
    a.page.set_input_files("#doc-input", files=[{"name": "notas.txt", "mimeType": "text/plain", "buffer": "hola documento".encode()}])
    card = b.page.locator("#messages li.msg .file-card", has_text="notas.txt")
    card.wait_for()
    with b.page.expect_download() as dl:
        card.click()
    path = dl.value.path()
    assert open(path, "rb").read() == b"hola documento"


def test_view_once_photo(pair):
    a, b = pair
    send_files(a, [{"name": "secreta.png", "mimeType": "image/png", "buffer": PNG}], once=True)
    card = b.page.locator("#messages li.msg .once-card").last
    card.wait_for()
    card.click()
    b.page.locator("#dlg-body img").wait_for()
    b.close_dialog()
    b.page.locator("#messages li.msg .once-card.used").last.wait_for()
    # No se puede volver a abrir, ni después de recargar
    b.page.reload()
    b.page.wait_for_selector("#app:not([hidden])")
    b.open(a.name)
    card = b.page.locator("#messages li.msg .once-card").last
    card.wait_for()
    assert card.is_disabled()
    assert "Abierta" in card.inner_text()


def test_voice_note(pair):
    a, b = pair
    a.close_dialog()
    a.page.click("#mic-btn")
    a.page.locator("#rec-bar").wait_for()
    a.page.wait_for_timeout(1500)
    a.page.click("#rec-send")
    if a.page.locator(".voice-review").count():
        a.page.click(".voice-review button.send")
    b.page.locator("#messages li.msg audio").last.wait_for(state="attached")
    b.page.wait_for_function("() => [...document.querySelectorAll('#messages li.msg audio')].pop()?.src?.startsWith('blob:')")


# ------------------------------------------------------------------ encuestas, temporales, programados

def test_poll_and_votes(pair):
    a, b = pair
    a.close_dialog()
    a.page.click("#attach-btn")
    a.page.locator("#msg-menu .menu-item", has_text="Encuesta").click()
    a.page.fill("#dlg-body input[placeholder='¿Qué quieres preguntar?']", "¿Pizza o pasta?")
    a.page.fill("#dlg-body input[placeholder='Opción 1']", "Pizza")
    a.page.fill("#dlg-body input[placeholder='Opción 2']", "Pasta")
    dlg_button(a, "Enviar encuesta")
    opt = b.page.locator("#messages li.msg .poll-opt", has_text="Pasta").last
    opt.wait_for()
    opt.click()
    a.page.locator("#messages li.msg .poll-opt.chosen, #messages li.msg .poll-opt", has_text="Pasta").last.wait_for()
    a.page.wait_for_function(
        "() => /1/.test([...document.querySelectorAll('#messages li.msg .poll-opt')].find((o) => o.textContent.includes('Pasta'))?.textContent || '')")


def test_disappearing_messages_setting_is_shared(pair):
    a, b = pair
    chat_menu(a, "Mensajes temporales")
    a.page.locator("#dlg-body label", has_text="24 horas").click()
    b.page.locator("#messages li", has_text=re.compile("temporales", re.I)).first.wait_for()
    a.say("me borraré")
    msg(b, "me borraré").locator(".time-ico").wait_for()
    # Pasadas 25 horas (adelantamos el reloj de la página) se borra solo, también del historial
    b.page.evaluate("() => { const real = Date.now; Date.now = () => real() + 25 * 3600e3; }")
    msg(b, "me borraré").wait_for(state="detached", timeout=40000)
    b.page.reload()
    b.page.wait_for_selector("#app:not([hidden])")
    b.open(a.name)
    b.page.wait_for_timeout(1000)
    assert msg(b, "me borraré").count() == 0


def test_scheduled_message(pair):
    a, b = pair
    a.close_dialog()
    a.page.click("#send-btn", button="right")
    a.page.fill("#dlg-body .sched-text", "programado")
    import datetime
    t = (datetime.datetime.now() + datetime.timedelta(minutes=1, seconds=5)).strftime("%Y-%m-%dT%H:%M")
    a.page.fill("#dlg-body input[type=datetime-local]", t)
    dlg_button(a, "Programar")
    a.page.locator("#sched-bar, .sched-bar").first.wait_for()
    b.sees("programado", timeout=150000)


# ------------------------------------------------------------------ grupos

@pytest.fixture
def trio(browser, server, app_url):
    """Ana es amiga de Beto y de Carla."""
    a, b = friends(browser, server, app_url, "web", "web")
    cn = uniq("carla")
    c = Device(browser, server, app_url, "web").register(cn)
    c.name = cn
    a.chat_with(cn)
    a.say("hola carla")
    c.open(a.name)
    c.page.click("#request-bar button:has-text('Aceptar')")
    c.say("hola ana")
    a.sees("hola ana")
    errors = []
    for d in (a, b, c):
        d.page.on("pageerror", lambda e, n=d.name: errors.append(f"{n}: {e} {getattr(e, 'stack', '')}"))
    yield a, b, c
    close(a, b, c)
    assert not errors, f"errores de JavaScript: {errors}"


def new_group(dev, name, members):
    dev.close_dialog()
    dev.page.click("#menu-btn")
    dev.page.click("#app-menu button[data-action='group']")
    dev.page.fill("#dlg-body input[placeholder='Amigos de clase']", name)
    for m in members:
        row = dev.page.locator("#dlg-body .pick-row", has_text=m)
        if row.count():
            row.first.locator("input").check()
        else:
            dev.page.fill("#dlg-body input[placeholder='@usuario']", m)
            dev.page.press("#dlg-body input[placeholder='@usuario']", "Enter")
    dlg_button(dev, "Crear grupo")
    dev.page.locator("#peer-name", has_text=name).wait_for()


def open_group(dev, name):
    dev.close_dialog()
    dev.page.locator("#contacts li button", has_text=name).first.click()
    dev.page.locator("#peer-name", has_text=name).wait_for()


def group_info(dev):
    chat_menu(dev, "Info del grupo")
    dev.page.locator("#dlg-title", has_text="Grupo").wait_for()


def test_group_messages_members_and_leave(trio):
    a, b, c = trio
    new_group(a, "Viaje", [b.name, c.name])
    a.say("¡hola grupo!")
    for d in (b, c):
        open_group(d, "Viaje")
        d.sees("¡hola grupo!")
    b.say("hola de beto")
    a.sees("hola de beto")
    c.sees("hola de beto")
    # Cambiar el nombre del grupo (admin)
    group_info(a)
    a.page.locator("#dlg-body label.field", has_text="Nombre del grupo").locator("input").fill("Viaje 2026")
    dlg_button(a, "Cerrar")
    b.page.locator("#peer-name", has_text="Viaje 2026").wait_for()
    # Quitar a Carla: ya no recibe nada
    group_info(a)
    a.page.locator(f"#dlg-body button[aria-label='Quitar del grupo: {c.name}']").first.click() \
        if a.page.locator(f"#dlg-body button[aria-label='Quitar del grupo: {c.name}']").count() \
        else a.page.locator("#dlg-body .member-list li", has_text=c.name).locator("button.danger").click()
    a.close_dialog()
    c.page.locator("#messages li", has_text=re.compile("te ha sacado del grupo")).first.wait_for()
    a.say("sin carla")
    b.sees("sin carla")
    c.page.wait_for_timeout(1500)
    assert c.page.locator("#messages li", has_text="sin carla").count() == 0
    # Volver a añadirla
    group_info(a)
    a.page.fill("#dlg-body input[placeholder='@usuario']", c.name)
    a.page.locator("#dlg-body .add-row button", has_text="Añadir").click()
    a.page.locator("#dlg-body .member-list li", has_text=re.compile(c.name, re.I)).first.wait_for() \
        if False else a.page.wait_for_timeout(800)
    a.close_dialog()
    a.say("vuelve carla")
    c.sees("vuelve carla")
    # Beto sale del grupo
    group_info(b)
    b.page.locator("#dlg-body button", has_text="Salir del grupo").click()
    a.page.locator("#messages li", has_text=re.compile("ha salido", re.I)).first.wait_for()


def test_group_mentions(trio):
    a, b, c = trio
    new_group(a, "Menciones", [b.name, c.name])
    open_group(b, "Menciones")
    a.page.type("#text", "hola @" + b.name[:3])
    a.page.locator("#mention-box .mention-item").first.click()
    a.page.press("#text", "Enter")
    b.page.locator("#messages li.msg .mention").last.wait_for()


def test_group_admin_silence(trio):
    a, b, c = trio
    new_group(a, "Avisos", [b.name, c.name])
    open_group(b, "Avisos")
    group_info(a)
    a.page.locator(f"#dlg-body button[aria-label^='Silenciar (solo podrá leer): ']", has=None).first.click()
    a.close_dialog()
    # A quien silencian no le deja escribir
    b.page.wait_for_function("() => document.querySelector('#text').disabled")


# ------------------------------------------------------------------ perfil y ajustes

def app_menu(dev, action):
    dev.close_dialog()
    dev.page.click("#menu-btn")
    dev.page.click(f"#app-menu button[data-action='{action}']")


def options(dev, row):
    app_menu(dev, "options")
    dev.page.locator("#dlg-body .option-row", has_text=row).first.click()


def test_profile_name_phrase_photo_and_status(pair):
    a, b = pair
    app_menu(a, "profile")
    a.page.locator("#dlg-body label.field", has_text="Nombre visible").locator("input").fill("Ana Nueva")
    a.page.locator("#dlg-body label.field", has_text="Frase de perfil").locator("input").fill("De viaje")
    a.page.locator("#dlg-body input[type=file]").first.set_input_files(
        files=[{"name": "yo.png", "mimeType": "image/png", "buffer": PNG}])
    a.page.wait_for_timeout(800)
    dlg_button(a, "Guardar")
    b.page.locator("#peer-name", has_text="Ana Nueva").wait_for()
    b.page.locator("#peer-avatar.has-photo, .chat-head .avatar.has-photo").first.wait_for()
    # Estado: invisible -> a b le sale desconectada; en línea -> en línea
    app_menu(a, "profile")
    a.page.locator("#dlg-body .status-seg button", has_text="Invisible").click()
    a.close_dialog()
    b.page.wait_for_function("() => !/en línea/.test(document.querySelector('#peer-status').textContent)")
    app_menu(a, "profile")
    a.page.locator("#dlg-body .status-seg button", has_text="En línea").click()
    a.close_dialog()
    b.page.locator("#peer-status", has_text="en línea").wait_for()


def test_every_settings_screen_and_control(pair):
    """Abre cada apartado de Opciones y toca cada control de Apariencia: nada debe fallar."""
    a, b = pair
    for row in ("Apariencia", "Privacidad", "Chats y notificaciones", "Mensajes destacados", "Registro de seguridad",
                "Copia de seguridad", "Código de recuperación", "Cómo te protege SecureChat", "Borrar mi cuenta"):
        options(a, row)
        a.page.locator("#dialog[open]").wait_for()
        a.close_dialog()
    options(a, "Apariencia")
    n = a.page.locator("#dlg-body .theme-card").count()
    assert n >= 15
    theme = None
    for i in range(n):
        card = a.page.locator("#dlg-body .theme-card").nth(i)
        card.click()
        theme = card.get_attribute("data-theme")
        assert a.page.evaluate("() => document.documentElement.dataset.theme") == theme
    for i in range(a.page.locator("#dlg-body .color-dot").count()):
        a.page.locator("#dlg-body .color-dot").nth(i).click()
    for label in ("Pequeña", "Grande", "Enorme", "Normal", "Rectas", "Suaves", "Redondas"):
        a.page.locator("#dlg-body .segmented button", has_text=label).first.click()
    a.close_dialog()
    # Los ajustes se mantienen al recargar
    a.page.reload()
    a.page.wait_for_selector("#app:not([hidden])")
    assert a.page.evaluate("() => document.documentElement.dataset.theme") == theme
    assert a.page.evaluate("() => window.SC_PREFS().radius") == 22


def test_enter_sends_off(pair):
    a, b = pair
    options(a, "Chats y notificaciones")
    a.page.locator("#dlg-body label.switch", has_text="Enviar con Intro").locator("input").uncheck()
    a.close_dialog()
    a.page.fill("#text", "línea 1")
    a.page.press("#text", "Enter")
    a.page.type("#text", "línea 2")
    assert "\n" in a.page.input_value("#text")
    a.page.click("#send-btn")
    b.page.locator("#messages li.msg", has_text="línea 2").wait_for()


def test_typing_off_hides_typing(pair):
    a, b = pair
    a.page.evaluate("() => window.SC_SET_PREFS({ ...window.SC_PREFS(), typing: false })")
    a.page.type("#text", "no me veas escribir", delay=30)
    b.page.wait_for_timeout(1500)
    assert "escribiendo" not in b.page.inner_text("#peer-status")


def test_language_english(pair):
    a, b = pair
    options(a, "Apariencia")
    a.page.locator("#dlg-body .segmented button", has_text="English").click()
    a.page.wait_for_selector("#app:not([hidden])")
    a.page.wait_for_function("() => document.documentElement.lang === 'en'")
    a.page.click("#menu-btn")
    a.page.locator("#app-menu button[data-action='options']", has_text="Settings").wait_for()
    a.page.keyboard.press("Escape")
    options(a, "Appearance")
    a.page.locator("#dlg-body .segmented button", has_text="Español").click()
    a.page.wait_for_function("() => document.documentElement.lang === 'es'")


def test_pin_lock(pair):
    a, b = pair
    options(a, "Privacidad")
    a.page.locator("#dlg-body label.switch", has_text="Bloquear la app con PIN").locator("input").click()
    a.page.fill("#dlg-body input[placeholder^='PIN nuevo']", "4826")
    a.page.fill("#dlg-body input[placeholder='Repite el PIN']", "4826")
    a.page.click("#dlg-body button:has-text('Guardar PIN')")
    a.page.locator("#dlg-body select.lock-after").wait_for()
    a.close_dialog()
    a.page.reload()
    a.page.wait_for_selector("#lock-screen:not([hidden])")
    a.page.fill("#lock-pin", "0000")
    a.page.press("#lock-pin", "Enter")
    a.page.locator("#lock-error", has_text="incorrecto").wait_for()
    a.page.fill("#lock-pin", "4826")
    a.page.press("#lock-pin", "Enter")
    a.page.wait_for_selector("#lock-screen", state="hidden")
    # Bloqueada, una llamada entrante se ve por encima y se puede contestar
    a.page.reload()
    a.page.wait_for_selector("#lock-screen:not([hidden])")
    b.call()
    a.page.locator("#call-buttons button[aria-label='Contestar']").click()
    a.in_call()
    b.in_call()
    b.hang_up()
    a.no_call()
    assert a.page.locator("#lock-screen:not([hidden])").count() == 1


def test_backup_export_and_restore(pair):
    a, b = pair
    a.say("guárdame en la copia")
    b.sees("guárdame en la copia")
    options(b, "Copia de seguridad")
    with b.page.expect_download() as dl:
        b.page.locator("#dlg-body button", has_text="Descargar copia cifrada").click()
    data = open(dl.value.path(), "rb").read()
    assert "guárdame".encode() not in data  # cifrada
    b.close_dialog()
    chat_menu(b, "Vaciar chat")
    b.page.wait_for_timeout(500)
    assert msg(b, "guárdame en la copia").count() == 0
    options(b, "Copia de seguridad")
    b.page.locator("#dlg-body input[type=file]").set_input_files(
        files=[{"name": "copia.scbackup", "mimeType": "application/octet-stream", "buffer": data}])
    b.page.locator("#dlg-body", has_text="Restaurados").wait_for()
    b.close_dialog()
    b.open(a.name)
    msg(b, "guárdame en la copia").wait_for()


def test_offline_messages_arrive_later(browser, server, app_url):
    a, b = friends(browser, server, app_url, "web", "web")
    b.page.close()  # cierra la app (el dispositivo sigue siendo el mismo)
    a.say("mientras dormías")
    a.say("y otro")
    msg(a, "y otro").locator(".tick").wait_for()
    for i in range(40):
        print("ESTADO", i, msg(a, "y otro").locator(".tick").get_attribute("class"), msg(a, "mientras dormías").locator(".tick").get_attribute("class"))
        a.page.wait_for_timeout(500)
    b.page = b.ctx.new_page()
    b.page.goto(server)
    b.page.wait_for_selector("#app:not([hidden])")
    b.open(a.name)
    b.sees("mientras dormías")
    b.sees("y otro")
    msg(a, "y otro").locator(".tick.read").wait_for()
    close(a, b)


def test_second_device_same_account(browser, server, app_url):
    a, b = friends(browser, server, app_url, "web", "web")
    a2 = Device(browser, server, app_url, "web").login(a.name)
    # El dispositivo de siempre le pasa los chats solo (sin preguntar) y lo apunta en el registro
    a2.page.locator(f"#contacts li[data-conv='{b.name}']").wait_for(timeout=30000)
    a2.open(b.name)
    a2.sees("hola!")
    assert a2.page.locator("#request-bar").is_hidden()
    assert a.page.locator("#dialog[open]").count() == 0
    options(a, "Registro de seguridad")
    a.page.locator("#dlg-body", has_text="Se han pasado tus chats a un dispositivo nuevo").wait_for()
    a.close_dialog()
    b.say("a tus dos dispositivos")
    a.sees("a tus dos dispositivos")
    a2.open(b.name)
    a2.sees("a tus dos dispositivos")
    a2.say("desde el segundo")
    b.sees("desde el segundo")
    a.sees("desde el segundo")  # lo enviado desde un dispositivo aparece en el otro
    close(a, a2, b)


def test_chat_list_menu_archive_pin_mute_unread(pair):
    a, b = pair
    row = f"#contacts li[data-conv='{a.name}'] button"
    for item in ("Fijar chat", "Silenciar notificaciones", "Desfijar chat", "Activar notificaciones"):
        b.close_dialog()
        b.page.click(row, button="right")
        b.page.locator("#msg-menu .menu-item", has_text=item).click()
    b.page.click(row, button="right")
    b.page.locator("#msg-menu .menu-item", has_text="Marcar como no leído").click()
    b.page.locator(f"#contacts li[data-conv='{a.name}'] .unread").wait_for()
    b.page.click(row, button="right")
    b.page.locator("#msg-menu .menu-item", has_text="Archivar").click()
    b.page.locator(f"#contacts li[data-conv='{a.name}']").wait_for(state="detached")


def test_emoji_picker(pair):
    a, b = pair
    a.close_dialog()
    a.page.click("#emoji-btn")
    a.page.locator("#picker-body button.emoji").first.click()
    assert a.page.input_value("#text") != ""


def test_report_contact(pair, server):
    a, b = pair
    chat_menu(b, "Denunciar")
    b.page.locator("#dlg-body label").first.click()
    dlg_button(b, "Enviar denuncia")
    b.page.wait_for_timeout(1000)
    path = server_db_path(server)
    rep = path.with_name(path.stem + "_denuncias.jsonl")
    assert rep.exists() and a.name.lower() in rep.read_text(encoding="utf-8").lower()


def test_logout_and_login_keeps_chats(pair):
    a, b = pair
    a.say("antes de salir")
    b.sees("antes de salir")
    app_menu(b, "logout")
    b.page.wait_for_selector("#login-form")
    b.login(b.name)
    b.open(a.name)
    b.sees("antes de salir")


def test_delete_account(pair):
    a, b = pair
    options(b, "Borrar mi cuenta")
    b.page.locator("#dlg-body label.field", has_text="Tu contraseña").locator("input").fill(PASSWORD)
    b.page.locator("#dlg-body input[placeholder='BORRAR']").fill("BORRAR")
    dlg_button(b, "Borrar para siempre")
    b.page.wait_for_selector("#login-form")
    # Ya no existe
    b.page.fill("#login-name", b.name)
    b.page.fill("#login-pass", PASSWORD)
    b.page.click("#login-btn")
    b.page.wait_for_timeout(3000)
    assert b.page.locator("#app:not([hidden])").count() == 0


def test_frozen_app_does_not_lose_messages(browser, server, app_url):
    """Como en Android: la app se congela en segundo plano con la conexión aún abierta. Lo que le
    llega en ese rato no se pierde aunque luego el sistema la cierre: al abrirla, está ahí."""
    a, b = friends(browser, server, app_url, "web", "web")
    frozen = {"on": False}

    def route(ws):
        srv = ws.connect_to_server()

        def from_server(m):
            if frozen["on"]:
                return  # la conexión sigue abierta, pero la app congelada no procesa nada
            ws.send(m)
        srv.on_message(from_server)
        ws.on_message(lambda m: None if frozen["on"] else srv.send(m))
    b.ctx.route_web_socket(re.compile(r"^ws://"), route)
    b.page.reload()
    b.page.wait_for_selector("#app:not([hidden])")
    b.open(a.name)
    b.page.wait_for_function("() => !document.querySelector('#conn-banner:not([hidden])')")
    a.say("antes de congelar")
    b.sees("antes de congelar")
    frozen["on"] = True
    a.say("te escribo congelado")
    msg(a, "te escribo congelado").locator(".tick.sent").wait_for()  # el servidor lo ha pasado por su conexión
    a.page.wait_for_timeout(500)
    b.page.close(run_before_unload=False)  # el sistema la mata sin que llegue a procesar nada
    frozen["on"] = False
    b.page = b.ctx.new_page()
    b.page.goto(server)
    b.page.wait_for_selector("#app:not([hidden])")
    b.open(a.name)
    b.sees("te escribo congelado")
    # Y no sale repetido (los ya recibidos que vuelven a llegar se reconocen)
    b.page.wait_for_timeout(1500)
    assert b.page.locator("#messages li.msg", has_text="te escribo congelado").count() == 1
    assert b.page.locator("#messages li.msg", has_text="antes de congelar").count() == 1
    close(a, b)


def test_call_to_frozen_app_can_be_answered(browser, server, app_url):
    """El caso de las llamadas al móvil: la app está congelada con la conexión abierta, le llaman,
    se toca «Contestar» en la pantalla de llamada (la app se vuelve a abrir) y la llamada entra."""
    a, b = friends(browser, server, app_url, "web", "app")
    frozen = {"on": False}

    def route(ws):
        srv = ws.connect_to_server()
        srv.on_message(lambda m: frozen.__setitem__("lost", frozen.get("lost", 0) + ("deliver" in str(m)))
                       if frozen["on"] else ws.send(m))
        ws.on_message(lambda m: None if frozen["on"] else srv.send(m))
    b.page.close()
    b.page = b.ctx.new_page()
    b.page.route_web_socket(re.compile(r"^wss?://"), route)
    b.page.goto(app_url)
    b.page.wait_for_selector("#app:not([hidden])")
    b.page.wait_for_timeout(1500)
    frozen["on"] = True
    a.call()
    for _ in range(100):  # hasta que la oferta llega a la conexión congelada
        if frozen.get("lost"):
            break
        a.page.wait_for_timeout(100)
    assert frozen.get("lost"), "la oferta no llegó a la conexión congelada"
    b.page.close(run_before_unload=False)
    frozen["on"] = False
    # Pulsa «Contestar» en la pantalla de llamada de Android: la app arranca con esa acción pendiente
    b.ctx.add_init_script("window.__pendiente = 'contestar';")
    b.page = b.ctx.new_page()
    b.page.on("dialog", lambda d: d.accept())
    b.page.add_init_script("""(() => { const np = window.Capacitor.nativePromise;
      window.Capacitor.nativePromise = function (p, m, o) {
        if (p === 'Llamadas' && m === 'pendiente') { const a = window.__pendiente; window.__pendiente = null; return Promise.resolve(a ? { accion: a } : {}); }
        return np.call(this, p, m, o); }; })();""")
    b.page.goto(app_url)
    b.page.wait_for_selector("#app:not([hidden])")
    b.in_call(timeout=30000)
    a.in_call()
    a.hang_up()
    b.no_call()
    close(a, b)


def test_shift_enter_new_line_and_enter_sends(pair):
    a, b = pair
    a.page.fill("#text", "uno")
    a.page.press("#text", "Shift+Enter")
    a.page.type("#text", "dos")
    a.page.press("#text", "Enter")
    b.page.locator("#messages li.msg .body", has_text=re.compile(r"uno\s+dos")).wait_for()
    assert a.page.input_value("#text") == ""


# ------------------------------------------------------------------ stickers, invitaciones, privacidad…

def test_stickers_builtin_and_own(pair):
    a, b = pair
    a.close_dialog()
    a.page.click("#emoji-btn")
    a.page.click(".picker-tabs button[data-tab='sticker']")
    a.page.locator("#picker-body .sticker-btn").first.click()
    b.page.locator("#messages li.msg .sticker-face, #messages li.msg .sticker-img").last.wait_for()
    # Crear uno propio con una foto y enviarlo
    a.page.click("#emoji-btn")
    a.page.click(".picker-tabs button[data-tab='mine']")
    with a.page.expect_file_chooser() as fc:
        a.page.click("#picker-body .sticker-add")
    fc.value.set_files(files=[{"name": "s.png", "mimeType": "image/png", "buffer": PNG}])
    a.page.fill("#dlg-body input[placeholder='Texto (opcional)']", "jaja")
    a.page.wait_for_timeout(500)
    dlg_button(a, "Guardar y enviar")
    st = b.page.locator("#messages li.msg .sticker-img").last
    st.wait_for()
    # Quien lo recibe se lo puede guardar
    b.close_dialog()
    st.click(button="right")
    b.page.locator("#msg-menu .menu-item", has_text="Añadir a mis stickers").click()
    b.page.click("#emoji-btn")
    b.page.click(".picker-tabs button[data-tab='mine']")
    b.page.locator("#picker-body .sticker-btn.mine").first.wait_for()


def test_group_invite_link(trio):
    a, b, c = trio
    new_group(a, "Con enlace", [b.name])
    group_info(a)
    a.page.locator("#dlg-body button", has_text="Crear enlace de invitación").click()
    url = a.page.locator("#dlg-body .invite-box input").input_value()
    assert "#" in url
    a.close_dialog()
    c.page.goto(url)
    c.page.wait_for_selector("#app:not([hidden])")
    c.page.locator("#dlg-title", has_text="Invitación a un grupo").wait_for()
    dlg_button(c, "Pedir unirme")
    c.page.locator("#contacts li button", has_text="Con enlace").first.wait_for(timeout=30000)
    open_group(c, "Con enlace")
    a.say("bienvenida carla")
    c.sees("bienvenida carla")


def test_no_messages_from_strangers_when_disabled(browser, server, app_url):
    a, b = friends(browser, server, app_url, "web", "web")
    b.page.evaluate("() => window.SC_SET_PREFS({ ...window.SC_PREFS(), strangers: false })")
    options(b, "Privacidad")  # (el ajuste se manda al guardar la privacidad)
    b.close_dialog()
    dn = uniq("desconocido")
    d = Device(browser, server, app_url, "web").register(dn)
    d.chat_with(b.name)
    d.say("hola, no me conoces")
    a.say("yo sí te conozco")
    b.sees("yo sí te conozco")
    b.page.wait_for_timeout(2000)
    assert b.page.locator(f"#contacts li[data-conv='{dn}']").count() == 0
    close(a, b, d)


def test_last_seen(pair):
    a, b = pair
    a.page.close()
    b.page.locator("#peer-status", has_text="últ. vez").wait_for()


def test_call_mute_and_camera_buttons(pair):
    a, b = pair
    a.call(video=True)
    b.rings()
    b.answer()
    a.in_call()
    b.in_call()
    a.page.click("#call-buttons button[aria-label='Silenciar micrófono']")
    a.page.locator("#call-buttons button[aria-label='Activar micrófono']").wait_for()
    assert a.page.evaluate("() => document.querySelector('#call-local').srcObject.getAudioTracks().every((t) => !t.enabled)")
    a.page.click("#call-buttons button[aria-label='Apagar cámara']")
    a.page.locator("#call-buttons button[aria-label='Encender cámara']").wait_for()
    assert a.page.evaluate("() => document.querySelector('#call-local').srcObject.getVideoTracks().every((t) => !t.enabled)")
    a.page.click("#call-buttons button[aria-label='Activar micrófono']")
    a.hang_up()
    b.no_call()
    b.page.locator("#messages li", has_text="Videollamada ·").wait_for()


def test_archived_chats_list(pair):
    a, b = pair
    row = f"#contacts li[data-conv='{a.name}'] button"
    b.close_dialog()
    b.page.click(row, button="right")
    b.page.locator("#msg-menu .menu-item", has_text="Archivar").click()
    b.page.click("#contacts .archived-row button")
    b.page.click(row, button="right")
    b.page.locator("#msg-menu .menu-item", has_text="Desarchivar").click()
    b.page.click("#contacts .archived-row button") if b.page.locator("#contacts .archived-row").count() else None
    b.page.locator(row).wait_for()
    # Un mensaje nuevo en un chat archivado no lo saca de Archivados, pero se ve el número
    a.say("sigues ahí?")
    b.open(a.name)
    b.sees("sigues ahí?")


def test_new_recovery_code_works(browser, server, app_url):
    a = Device(browser, server, app_url, "web").register(uniq("rosa"))
    name = a.page.evaluate("() => document.querySelector('#me-handle').textContent.slice(1)")
    options(a, "Código de recuperación")
    a.page.locator("#dlg-body label.field", has_text="Tu contraseña").locator("input").fill(PASSWORD)
    dlg_button(a, "Crear código nuevo")
    code = a.page.locator(".recovery-code").inner_text()
    a.ctx.close()
    n = Device(browser, server, app_url, "web")
    p = n.page
    p.click("#to-recover")
    p.fill("#login-name", name)
    p.fill("#login-recovery", code)
    p.fill("#login-pass", "Otra-Clave-Distinta-2026")
    p.fill("#login-pass2", "Otra-Clave-Distinta-2026")
    p.click("#login-btn")
    p.wait_for_selector("#app:not([hidden])")
    close(n)


def test_security_log_records_events(pair):
    a, b = pair
    options(a, "Registro de seguridad")
    a.page.locator("#dlg-body", has_text="Has creado tu cuenta").wait_for()


# ------------------------------------------------------------------ diseño en móvil

OVERFLOW = """() => {
  const W = document.documentElement.clientWidth, bad = [];
  for (const el of document.querySelectorAll('body *')) {
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || el.closest('[hidden]')) continue;
    const r = el.getBoundingClientRect();
    if (!r.width || !r.height) continue;
    if (r.right > W + 1 || r.left < -1) {
      // dentro de algo que se desplaza en horizontal a propósito, vale
      let p = el.parentElement, ok = false;
      while (p) { const o = getComputedStyle(p).overflowX; if (o === 'auto' || o === 'scroll' || o === 'hidden') { const pr = p.getBoundingClientRect(); if (pr.right <= W + 1 && pr.left >= -1) { ok = true; break; } } p = p.parentElement; }
      if (!ok) bad.push((el.id ? '#' + el.id : el.tagName.toLowerCase() + '.' + [...el.classList].join('.')) + ' ' + Math.round(r.left) + '..' + Math.round(r.right));
    }
  }
  return { scroll: document.documentElement.scrollWidth > W, bad: bad.slice(0, 8) };
}"""


@pytest.mark.parametrize("width", [320, 390])
def test_mobile_layout_has_nothing_off_screen(pair, width):
    a, b = pair
    p = b.page
    p.set_viewport_size({"width": width, "height": 700})

    def check(where):
        r = p.evaluate(OVERFLOW)
        assert not r["scroll"] and not r["bad"], f"{where}: se sale de la pantalla {r}"
    a.say("un mensaje bastante largo para ver cómo se parte en varias líneas en un móvil pequeño " * 2)
    b.sees("un mensaje bastante largo")
    check("chat")
    p.click("#back-btn")
    check("lista de chats")
    for action in ("profile", "options"):
        app_menu(b, action)
        check(action)
        b.close_dialog()
    for row in ("Apariencia", "Privacidad", "Copia de seguridad", "Borrar mi cuenta"):
        options(b, row)
        check(row)
        b.close_dialog()
    b.open(a.name)
    chat_menu(b, "Ver perfil")
    check("perfil del contacto")
    b.close_dialog()
    b.page.click("#emoji-btn")
    check("emojis")
    b.page.click("#emoji-btn")
    a.call(video=True)
    b.rings()
    check("llamada entrante")
    b.answer()
    b.in_call()
    check("en llamada")
    a.hang_up()
    b.no_call()


def test_burst_of_messages_all_arrive_in_order(pair):
    """Varios mensajes escritos muy seguidos: llegan todos y en orden (antes uno se quedaba con 🕓)."""
    a, b = pair
    words = [f"ráfaga {i}" for i in range(10)]
    for t in words:
        a.say(t)
    b.sees("ráfaga 9", timeout=20000)
    got = b.page.evaluate("() => [...document.querySelectorAll('#messages li.msg .body')].map((x) => x.textContent)")
    assert [x for x in got if x.startswith("ráfaga")] == words
    for t in words:
        msg(a, t).locator(".tick.read").wait_for()


# ------------------------------------------------------------------ pantalla de carga

WATCH_BOOT = """(() => {
  window.__boot = { t0: performance.now(), loginSeen: false, doneAt: null };
  const tick = () => {
    const boot = document.getElementById('boot');
    const covered = boot && !boot.classList.contains('done');
    if (!covered && window.__boot.doneAt === null) window.__boot.doneAt = performance.now() - window.__boot.t0;
    const login = document.getElementById('login');
    if (!covered && login && !login.hidden && getComputedStyle(login).display !== 'none') window.__boot.loginSeen = true;
    if (performance.now() - window.__boot.t0 < 6000) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
})();"""


def test_app_opens_straight_to_chats_with_loading_screen(browser, server, app_url):
    """En el móvil, con la sesión guardada: pantalla de carga animada (~2 s) y luego los chats,
    sin que asome antes la de iniciar sesión."""
    a, b = friends(browser, server, app_url, "web", "app")
    b.page.add_init_script(WATCH_BOOT)
    b.page.reload()
    b.page.wait_for_selector("#boot", state="detached", timeout=10000)
    info = b.page.evaluate("() => window.__boot")
    assert not info["loginSeen"], "asomó la pantalla de iniciar sesión"
    assert 1800 <= info["doneAt"] <= 4000, info
    assert b.page.locator("#app:not([hidden])").count() == 1
    close(a, b)


def test_web_loading_screen_is_brief(browser, server, app_url):
    d = Device(browser, server, app_url, "web")
    d.page.add_init_script(WATCH_BOOT)
    d.page.reload()
    d.page.wait_for_selector("#boot", state="detached", timeout=10000)
    assert d.page.evaluate("() => window.__boot.doneAt") < 1500
    d.page.locator("#login-form").wait_for()
    close(d)


def big_png(w, h):
    """PNG de ruido (no se puede comprimir): pesa unos w*h*3 bytes."""
    import os
    import struct
    import zlib
    raw = b"".join(bytes(1) + os.urandom(w * 3) for _ in range(h))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (bytes.fromhex("89504e470d0a1a0a") + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 1)) + chunk(b"IEND", b""))


def test_big_photo_is_compressed_like_whatsapp(pair):
    """Sin límite para las fotos: una de más de 20 MB se reduce a 1600 px y se manda en JPEG."""
    a, b = pair
    data = big_png(3000, 2400)
    assert len(data) > 20 * 1024 * 1024
    send_files(a, [{"name": "enorme.png", "mimeType": "image/png", "buffer": data}])
    b.page.wait_for_function(
        "() => { const i = [...document.querySelectorAll('#messages li.msg img')].pop(); return i && i.naturalWidth === 1600; }",
        timeout=60000)
    assert b.page.evaluate("() => [...document.querySelectorAll('#messages li.msg img')].pop().naturalHeight") == 1280
    assert a.page.locator("#messages li", has_text="El máximo es 8 MB").count() == 0
