import argparse
import base64
import hashlib
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from html import escape
from pathlib import Path

# ─── Podešavanja ────────────────────────────────────────────────
# Podrazumevano se koriste isti webhook.site sandučići kao u
# aplikaciji „Trust the Message“ (customtkinter verzija).

DEFAULT_ATTACKER_INBOX = (
    "https://webhook.site/65877f97-1c68-4934-9ff4-655714eed040"
)
DEFAULT_STUDENT_INBOX = (
    "https://webhook.site/ecba1760-0994-4fde-b679-f1ae66e272bd"
)


def env_flag(name, default=False):
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


ON_VERCEL = os.getenv("VERCEL", "").strip() == "1"
HAS_INBOX_CONFIG = bool(
    os.getenv("ATTACKER_INBOX_URL", "").strip()
    or os.getenv("STUDENT_INBOX_URL", "").strip()
)
HAS_ROLE_CONFIG = os.getenv("QFF_ROLE", "").strip().lower() not in ("", "all")

# Na Vercelu je remote režim podrazumevan: lokalni režim drži sesiju
# u memoriji, a serverless funkcije nemaju garantovan jedan proces.
REMOTE_DEFAULT = env_flag(
    "QFF_REMOTE",
    default=ON_VERCEL or HAS_INBOX_CONFIG or HAS_ROLE_CONFIG,
)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Trust the Message — ML-DSA-44 demo",
    )
    parser.add_argument(
        "--remote",
        action="store_true",
        default=REMOTE_DEFAULT,
        help="više računara: poruke idu preko webhook.site sandučeta",
    )
    parser.add_argument(
        "--attacker-inbox",
        default=os.getenv("ATTACKER_INBOX_URL", DEFAULT_ATTACKER_INBOX),
        help="webhook.site URL napadačkog sandučeta",
    )
    parser.add_argument(
        "--student-inbox",
        default=os.getenv("STUDENT_INBOX_URL", DEFAULT_STUDENT_INBOX),
        help="webhook.site URL učeničkog sandučeta",
    )
    parser.add_argument(
        "--webhook-base",
        default=os.getenv("WEBHOOK_BASE", "https://webhook.site"),
        help="osnovni URL webhook.site servisa",
    )
    parser.add_argument(
        "--role",
        choices=("all", "professor", "attacker", "student"),
        default=os.getenv("QFF_ROLE", "all").strip().lower() or "all",
        help="koja uloga se prikazuje u --remote režimu",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="automatsko osvežavanje pri izmeni .py/.css fajla",
    )
    args, _unknown = parser.parse_known_args()
    return args


ARGS = parse_args()
RELOAD = ARGS.reload
REMOTE = ARGS.remote
ROLE = ARGS.role
ATTACKER_INBOX_URL = ARGS.attacker_inbox.strip().rstrip("/")
STUDENT_INBOX_URL = ARGS.student_inbox.strip().rstrip("/")
WEBHOOK_BASE = ARGS.webhook_base.strip().rstrip("/")

print(
    f"[trust-the-message] remote={REMOTE} role={ROLE} "
    f"vercel={ON_VERCEL}",
    flush=True,
)

# ─── Razvojni režim: automatsko osvežavanje ─────────────────────
# `python main.py --reload` ponovo učitava interfejs posle svake
# izmene .py/.css fajla — bez restarta servera i bez promene porta.

PROJECT_DIR = Path(__file__).resolve().parent
STAMP_DIR = PROJECT_DIR / ".devwatch"
STAMP_FILE = STAMP_DIR / "stamp.py"

if RELOAD and not os.environ.get("GRADIO_WATCH_DIRS"):
    # Gradio prati samo ovaj mali direktorijum. Da prati ceo projekat,
    # prolazio bi i kroz .venv pri svakoj proveri (veliki utrošak CPU-a).
    STAMP_DIR.mkdir(exist_ok=True)
    STAMP_FILE.touch()
    os.environ["GRADIO_WATCH_DIRS"] = str(STAMP_DIR)
    os.environ["GRADIO_WATCH_MODULE_NAME"] = Path(__file__).stem
    os.environ["GRADIO_WATCH_DEMO_PATH"] = str(Path(__file__).resolve())
    os.environ["GRADIO_WATCH_DEMO_NAME"] = "app"

AUTO_REFRESH_JS = r"""
() => {
  if (window.__qffAutoRefresh) return;
  window.__qffAutoRefresh = true;

  // Svaki reload pravi novi Blocks sa novim app_id-jem, pa promena
  // tog broja znači da je kod izmenjen (ili da je server restartovan).
  const prefix = ((window.gradio_config && window.gradio_config.api_prefix) || "/gradio_api")
    .replace(/^\/+|\/+$/g, "");
  const url = new URL(prefix + "/app_id", window.location.href);

  let last = null;
  async function check() {
    try {
      const res = await fetch(url, { cache: "no-store" });
      if (!res.ok) return;
      const text = await res.text();
      if (last === null) { last = text; return; }
      if (text !== last) window.location.reload();
    } catch (e) {
      // Server se upravo restartuje — pokušaj ponovo u sledećem ciklusu.
    }
  }

  check();
  setInterval(check, 600);
}
"""

import gradio as gr
from pqcrypto.sign import ml_dsa_44


def watch_project_files():
    """Dodiruje stamp fajl kad se promeni neki fajl projekta."""
    if os.environ.get("_QFF_WATCHING"):
        return
    os.environ["_QFF_WATCHING"] = "1"
    print(f"[dev] Hot reload aktivan — pratim .py/.css u {PROJECT_DIR}", flush=True)

    def snapshot():
        return {
            p.name: p.stat().st_mtime_ns
            for p in PROJECT_DIR.glob("*")
            if p.is_file() and p.suffix in {".py", ".css"}
        }

    def loop():
        last = snapshot()
        while True:
            time.sleep(0.4)
            current = snapshot()
            if current != last:
                last = current
                time.sleep(0.2)  # sačekaj da se upis fajla završi
                try:
                    STAMP_FILE.touch()
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()


# ─── Kriptografija ──────────────────────────────────────────────

def make_keys():
    return ml_dsa_44.generate_keypair()


def sign_text(private_key, message):
    if not isinstance(message, str):
        raise TypeError("message must be text")
    return ml_dsa_44.sign(private_key, message.encode("utf-8"))


def verify_text(public_key, message, signature):
    if not isinstance(message, str):
        raise TypeError("message must be text")
    try:
        return bool(
            ml_dsa_44.verify(
                public_key, message.encode("utf-8"), signature
            )
        )
    except (ValueError, TypeError):
        return False


# ─── Logika aplikacije ──────────────────────────────────────────

DEFAULT_MESSAGE = "Kolokvijum je u petak u 13h, u sali 56."
FAKE_LINK = "https://skolski-dodatak.example"


def status_box(title, detail, color="#475569"):
    return (
        f'<div style="padding:16px;border:2px solid {color};'
        f'border-radius:12px;">'
        f'<strong style="color:{color}">{escape(title)}</strong>'
        f'<p style="margin-bottom:0">{escape(detail)}</p>'
        f'</div>'
    )


WAITING = status_box(
    "ČEKANJE",
    "Nastavnik prvo treba da potpiše i pošalje obaveštenje."
)

STUDENT_READY = status_box(
    "SPREMNO",
    "Izaberi poruku i klikni „Proveri i otvori“.",
)


def require_signed(state):
    if state is None or state.get("signature") is None:
        raise gr.Error("Prvo klikni „Potpiši i pošalji“.")


def teacher_send(text, state):
    if not text.strip():
        raise gr.Error("Unesi obaveštenje.")

    new_state = dict(state or {})

    # Privatni ključ ostaje u pozadini, zasebno za svaku sesiju.
    if "public_key" not in new_state:
        pk, sk = make_keys()
        new_state["public_key"] = pk
        new_state["private_key"] = sk

    signature = sign_text(new_state["private_key"], text)

    new_state.update(
        original=text,
        signature=signature,
        received=None,
    )

    evidence = (
        "Algoritam: ML-DSA-44\n"
        f"Javni ključ: {len(new_state['public_key'])} bajtova\n"
        f"Potpis: {len(signature)} bajtova\n"
        f"Početak potpisa: {signature.hex()[:32]}..."
    )

    return (
        new_state,
        text,
        evidence,
        "Nema primljene poruke.",
        WAITING,
        "",
    )


def attacker_add_link(text, state):
    require_signed(state)
    return (
        text
        + "\n\nPre kolokvijuma obavezno preuzmite dodatak:\n"
        + FAKE_LINK
    )


def attacker_restore(state):
    require_signed(state)
    return state["original"]


def attacker_forward(text, state):
    require_signed(state)

    new_state = dict(state)

    # Menja se tekst, ali se prosleđuje ORIGINALNI potpis.
    new_state["received"] = {
        "message": text,
        "signature": state["signature"],
    }

    return (
        new_state,
        "Poruka je stigla. Potpis još nije proveren.",
        status_box(
            "NEPROVERENO",
            "Klikni „Proveri i otvori“.",
            "#b45309",
        ),
        "",
    )


def student_check(state, wrong_key=False):
    require_signed(state)

    packet = state.get("received")
    if packet is None:
        raise gr.Error("Prvo prosledi poruku učeniku.")

    # Pretpostavka: škola je pouzdano dostavila ovaj javni ključ.
    expected_key = state["public_key"]

    if wrong_key:
        expected_key, _ = make_keys()

    valid = verify_text(
        expected_key,
        packet["message"],
        packet["signature"],
    )

    if valid:
        return (
            status_box(
                "✅ ACCEPTED — potpis važi",
                "Poruka odgovara potpisu i pouzdanom "
                "nastavnikovom javnom ključu.",
                "#15803d",
            ),
            packet["message"],
        )

    detail = (
        "Provera je namerno izvršena pogrešnim javnim ključem."
        if wrong_key
        else
        "Poruka, potpis i očekivani javni ključ ne odgovaraju "
        "jedno drugom. Sadržaj nije otvoren."
    )

    return (
        status_box(
            "⛔ REJECTED — potpis ne važi",
            detail,
            "#b91c1c",
        ),
        "",
    )


def student_wrong_key(state):
    return student_check(state, wrong_key=True)


# ─── Prevod preko webhook.site (više računara) ──────────────────

ENVELOPE_APP = "mldsa-demo-gradio"
HTTP_HEADERS = {
    "User-Agent": "mldsa-demo-gradio/1.0",
    "Content-Type": "application/json",
    "Accept": "application/json",
}

if REMOTE:
    from keys_data import KEYS

    PROFESSOR_PUBLIC_KEY = base64.b64decode(KEYS[0]["public"])
    PROFESSOR_SECRET_KEY = base64.b64decode(KEYS[0]["secret"])
    PROFESSOR_FINGERPRINT = hashlib.sha256(
        PROFESSOR_PUBLIC_KEY
    ).hexdigest()[:16]


def post_envelope(url, text, signature_b64):
    """Šalje poruku u webhook.site sanduče."""
    envelope = {
        "app": ENVELOPE_APP,
        "id": uuid.uuid4().hex[:8],
        "text": text,
        "signature": signature_b64,
    }
    request = urllib.request.Request(
        url,
        json.dumps(envelope).encode("utf-8"),
        HTTP_HEADERS,
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()
    return envelope


def fetch_envelopes(url):
    """Vraća poruke iz webhook.site sandučeta, najstarija prva."""
    token = url.rstrip("/").split("/")[-1]
    api = (
        f"{WEBHOOK_BASE}/token/{token}/requests"
        "?sorting=newest&per_page=50"
    )
    request = urllib.request.Request(api, headers=HTTP_HEADERS)
    with urllib.request.urlopen(request, timeout=10) as response:
        data = json.load(response).get("data", [])

    items = []
    for entry in data:
        try:
            envelope = json.loads(entry.get("content") or "")
        except (TypeError, ValueError):
            continue
        if (
            isinstance(envelope, dict)
            and envelope.get("app") == ENVELOPE_APP
            and isinstance(envelope.get("text"), str)
        ):
            items.append(
                {
                    "key": entry.get("uuid") or envelope.get("id"),
                    "created": entry.get("created_at") or "",
                    "envelope": envelope,
                }
            )
    items.sort(key=lambda item: item["created"])
    return items


def inbox_error(prefix, error):
    if isinstance(error, urllib.error.HTTPError) and error.code == 429:
        return (
            f"{prefix}: webhook.site je ograničio broj zahteva (429). "
            "Sačekaj minut pa pokušaj ponovo."
        )
    return f"{prefix}: {error}"


def envelope_label(item):
    text = " ".join(item["envelope"]["text"].split())
    short = text[:38] + ("…" if len(text) > 38 else "")
    stamp = item["created"][11:19]
    return f"{stamp} · {short}" if stamp else short


def envelope_value(envelope):
    """Serijalizuje poruku u vrednost dropdown-a (bez serverske sesije)."""
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))


def envelope_choices(items):
    return [
        (envelope_label(item), envelope_value(item["envelope"]))
        for item in reversed(items)
    ]


def parse_envelope(value):
    if not value:
        return None
    try:
        envelope = json.loads(value)
    except (TypeError, ValueError):
        return None
    if not isinstance(envelope, dict) or not isinstance(
        envelope.get("text"), str
    ):
        return None
    return envelope


def attacker_note(envelope):
    if envelope.get("signature"):
        return (
            "Original je potpisan. Potpis se prosleđuje neizmenjen — "
            "napadač nema privatni ključ."
        )
    return "Original nije potpisan."


def teacher_send_remote(text):
    if not text.strip():
        raise gr.Error("Unesi obaveštenje.")

    signature = sign_text(PROFESSOR_SECRET_KEY, text)
    signature_b64 = base64.b64encode(signature).decode("ascii")

    try:
        post_envelope(ATTACKER_INBOX_URL, text, signature_b64)
    except Exception as error:
        raise gr.Error(inbox_error("Slanje nije uspelo", error)) from error

    evidence = (
        "Režim: webhook.site\n"
        "Algoritam: ML-DSA-44\n"
        f"Javni ključ: {len(PROFESSOR_PUBLIC_KEY)} bajtova\n"
        f"Potpis: {len(signature)} bajtova\n"
        f"Početak potpisa: {signature.hex()[:32]}..."
    )
    return evidence, status_box(
        "POSLATO",
        "Poruka je poslata u napadačko sanduče. "
        "Napadač treba da klikne „Osveži sanduče“.",
        "#15803d",
    )


def attacker_refresh_remote():
    try:
        items = fetch_envelopes(ATTACKER_INBOX_URL)
    except Exception as error:
        return (
            gr.update(choices=[], value=None),
            "",
            "",
            status_box(
                "GREŠKA",
                inbox_error("Napadačko sanduče", error),
                "#b91c1c",
            ),
        )

    if not items:
        return (
            gr.update(choices=[], value=None),
            "",
            "",
            status_box(
                "PRAZNO",
                "Sanduče je prazno. Nastavnik još nije poslao poruku.",
                "#475569",
            ),
        )

    choices = envelope_choices(items)
    newest = items[-1]["envelope"]
    return (
        gr.update(choices=choices, value=choices[0][1]),
        newest["text"],
        attacker_note(newest),
        status_box(
            "OSVEŽENO",
            f"Broj poruka u sandučetu: {len(items)}.",
            "#15803d",
        ),
    )


def attacker_pick_remote(value):
    envelope = parse_envelope(value)
    if envelope is None:
        return gr.update(), ""
    return envelope["text"], attacker_note(envelope)


def attacker_add_link_remote(text):
    return text + "\n\nPre kolokvijuma obavezno preuzmite dodatak:\n" + FAKE_LINK


def attacker_restore_remote(value):
    envelope = parse_envelope(value)
    if envelope is None:
        raise gr.Error("Prvo osveži sanduče i izaberi poruku.")
    return envelope["text"]


def attacker_forward_remote(text, value):
    envelope = parse_envelope(value)
    if envelope is None:
        raise gr.Error("Prvo osveži sanduče i izaberi poruku.")

    try:
        post_envelope(STUDENT_INBOX_URL, text, envelope.get("signature"))
    except Exception as error:
        raise gr.Error(inbox_error("Slanje nije uspelo", error)) from error

    return status_box(
        "PROSLEĐENO",
        "Poruka je poslata u učeničko sanduče. "
        "Učenik treba da klikne „Osveži sanduče“.",
        "#15803d",
    )


def student_refresh_remote():
    try:
        items = fetch_envelopes(STUDENT_INBOX_URL)
    except Exception as error:
        return (
            gr.update(choices=[], value=None),
            status_box(
                "GREŠKA",
                inbox_error("Učeničko sanduče", error),
                "#b91c1c",
            ),
            gr.update(),
            gr.update(),
        )

    if not items:
        return (
            gr.update(choices=[], value=None),
            status_box(
                "PRAZNO",
                "Sanduče je prazno. Napadač još nije prosledio poruku.",
                "#475569",
            ),
            WAITING,
            "",
        )

    choices = envelope_choices(items)
    return (
        gr.update(choices=choices, value=choices[0][1]),
        status_box(
            "OSVEŽENO",
            f"Broj poruka u sandučetu: {len(items)}.",
            "#15803d",
        ),
        STUDENT_READY,
        "",
    )


def student_check_remote(value, wrong_key=False):
    envelope = parse_envelope(value)
    if envelope is None:
        raise gr.Error("Prvo osveži sanduče i izaberi poruku.")

    signature_b64 = envelope.get("signature")
    if not signature_b64:
        return (
            status_box(
                "⛔ REJECTED — poruka nije potpisana",
                "Poruka je stigla bez potpisa, pa se ne može prihvatiti.",
                "#b91c1c",
            ),
            "",
        )

    expected_key = PROFESSOR_PUBLIC_KEY
    if wrong_key:
        expected_key, _ = make_keys()

    try:
        signature = base64.b64decode(signature_b64)
    except (TypeError, ValueError):
        signature = b""

    if verify_text(expected_key, envelope["text"], signature):
        return (
            status_box(
                "✅ ACCEPTED — potpis važi",
                "Poruka odgovara potpisu i pouzdanom "
                "nastavnikovom javnom ključu.",
                "#15803d",
            ),
            envelope["text"],
        )

    detail = (
        "Provera je namerno izvršena pogrešnim javnim ključem."
        if wrong_key
        else
        "Poruka, potpis i očekivani javni ključ ne odgovaraju "
        "jedno drugom. Sadržaj nije otvoren."
    )
    return (
        status_box("⛔ REJECTED — potpis ne važi", detail, "#b91c1c"),
        "",
    )


def student_wrong_key_remote(value):
    return student_check_remote(value, wrong_key=True)


# ─── Grafički interfejs ─────────────────────────────────────────

with gr.Blocks(title="Trust the Message") as app:
    session = gr.State(None)

    header = (
        "# 🔐 Trust the Message\n"
        "### Nastavnik → Napadač → Učenik\n"
        "Demonstracija digitalnog potpisivanja pomoću ML-DSA-44."
    )
    if REMOTE:
        header += (
            "\n\n**Režim: više računara.** Poruke putuju preko "
            "webhook.site sandučeta, a učenik veruje unapred poznatom "
            "javnom ključu nastavnika."
        )
    gr.Markdown(header)

    active_roles = (
        {"professor", "attacker", "student"}
        if not REMOTE or ROLE == "all"
        else {ROLE}
    )
    selected_role = ROLE if (REMOTE and ROLE != "all") else "professor"

    with gr.Tabs(selected=selected_role):
        with gr.Tab(
            "👨‍🏫 1. Nastavnik",
            id="professor",
            visible="professor" in active_roles,
        ):
            gr.Markdown(
                "Napiši obaveštenje i potpiši ga privatnim ključem."
            )

            teacher_text = gr.Textbox(
                label="Obaveštenje",
                value=DEFAULT_MESSAGE,
                lines=6,
            )

            sign_button = gr.Button(
                "Potpiši i pošalji",
                variant="primary",
            )

            signature_info = gr.Textbox(
                label="Podaci o potpisu",
                lines=4,
                interactive=False,
            )

            prof_status = gr.HTML(visible=REMOTE)

            gr.Markdown(
                "Privatni ključ ostaje u pozadini. "
                "Posle izmene obaveštenja potrebno je novo potpisivanje."
            )

        with gr.Tab(
            "🕵️ 2. Napadač",
            id="attacker",
            visible="attacker" in active_roles,
        ):
            gr.Markdown(
                "Klikni **Osveži sanduče** da preuzmeš poruku sa "
                "webhook.site, izmeni tekst i prosledi je dalje — "
                "potpis ostaje originalan."
                if REMOTE
                else
                "Presretnuta poruka se prenosi iz taba **Nastavnik**. "
                "Izmeni tekst i prosledi je dalje — potpis ostaje originalan."
            )

            attacker_refresh_button = gr.Button(
                "Osveži sanduče (webhook.site)",
                visible=REMOTE,
            )

            attacker_choices = gr.Dropdown(
                label="Presretnute poruke",
                choices=[],
                interactive=True,
                visible=REMOTE,
            )

            attacker_note_box = gr.Markdown(visible=REMOTE)
            attacker_status = gr.HTML(visible=REMOTE)

            intercepted_text = gr.Textbox(
                label="Presretnuta poruka — izmeni tekst",
                placeholder="Ovde će stići potpisano obaveštenje.",
                lines=6,
                interactive=True,
            )

            add_link_button = gr.Button("Dodaj lažni link")
            restore_button = gr.Button("Vrati originalnu poruku")

            forward_button = gr.Button(
                "Prosledi učeniku",
                variant="primary",
            )

            gr.Markdown(
                "**Potpis ostaje originalan.** "
                "Napadač nema nastavnikov privatni ključ.\n\n"
                "Posle svake izmene ponovo prosledi poruku."
            )

        with gr.Tab(
            "🎓 3. Učenik",
            id="student",
            visible="student" in active_roles,
        ):
            gr.Markdown(
                "Klikni **Osveži sanduče**, izaberi poruku i proveri "
                "potpis pouzdanim javnim ključem škole."
                if REMOTE
                else
                "Primljena poruka se prenosi iz taba **Napadač**. "
                "Proveri potpis pouzdanim javnim ključem škole."
            )

            trusted_key_info = gr.Markdown(
                (
                    f"**Pouzdani javni ključ nastavnika** — SHA-256: "
                    f"`{PROFESSOR_FINGERPRINT}…`\n\n"
                    "Učenik ga je dobio preko pouzdanog kanala, "
                    "ne preko mreže."
                    if REMOTE
                    else ""
                ),
                visible=REMOTE,
            )

            student_refresh_button = gr.Button(
                "Osveži sanduče (webhook.site)",
                visible=REMOTE,
            )

            student_choices = gr.Dropdown(
                label="Primljene poruke",
                choices=[],
                interactive=True,
                visible=REMOTE,
            )

            student_status = gr.HTML(visible=REMOTE)

            delivery_info = gr.Textbox(
                label="Prijem poruke",
                value="Nema primljene poruke.",
                interactive=False,
                visible=not REMOTE,
            )

            verify_button = gr.Button(
                "Proveri i otvori",
                variant="primary",
            )

            verdict = gr.HTML(WAITING)

            opened_message = gr.Textbox(
                label="Otvorena, proverena poruka",
                lines=6,
                interactive=False,
            )

            wrong_key_button = gr.Button(
                "Test: proveri pogrešnim ključem"
            )

    with gr.Accordion("Kako radi demonstracija?", open=False):
        gr.Markdown(
            """
- Nastavnik potpisuje tačan sadržaj poruke privatnim ključem.
- Napadač može da promeni tekst, ali ne dobija privatni ključ.
- Učenik proverava primljeni tekst i potpis pouzdanim javnim ključem.
- Provera koristi kriptografiju, ne poređenje sa sačuvanim originalom.
- Potpis ne šifruje poruku i ne otkriva malware.
- Ako nastavnik sam potpiše opasan sadržaj, potpis će biti validan.
- Lažni link je izmišljen i prikazuje se samo kao tekst.
- Tri uloge su simulirane; ovo nije pravo mrežno presretanje.
"""
            + (
                "- U `--remote` režimu poruke zaista putuju preko "
                "webhook.site; sanduča su javna, pa ih ne koristi za tajne."
                if REMOTE
                else ""
            )
        )

    events = {
        "concurrency_id": "school_demo",
        "concurrency_limit": 1,
    }

    if REMOTE:
        sign_button.click(
            teacher_send_remote,
            inputs=teacher_text,
            outputs=[signature_info, prof_status],
            **events,
        )

        attacker_refresh_button.click(
            attacker_refresh_remote,
            outputs=[
                attacker_choices,
                intercepted_text,
                attacker_note_box,
                attacker_status,
            ],
            **events,
        )

        attacker_choices.change(
            attacker_pick_remote,
            inputs=attacker_choices,
            outputs=[intercepted_text, attacker_note_box],
            **events,
        )

        add_link_button.click(
            attacker_add_link_remote,
            inputs=intercepted_text,
            outputs=intercepted_text,
            **events,
        )

        restore_button.click(
            attacker_restore_remote,
            inputs=attacker_choices,
            outputs=intercepted_text,
            **events,
        )

        forward_button.click(
            attacker_forward_remote,
            inputs=[intercepted_text, attacker_choices],
            outputs=attacker_status,
            **events,
        )

        student_refresh_button.click(
            student_refresh_remote,
            outputs=[
                student_choices,
                student_status,
                verdict,
                opened_message,
            ],
            **events,
        )

        verify_button.click(
            student_check_remote,
            inputs=student_choices,
            outputs=[verdict, opened_message],
            **events,
        )

        wrong_key_button.click(
            student_wrong_key_remote,
            inputs=student_choices,
            outputs=[verdict, opened_message],
            **events,
        )
    else:
        sign_button.click(
            teacher_send,
            inputs=[teacher_text, session],
            outputs=[
                session,
                intercepted_text,
                signature_info,
                delivery_info,
                verdict,
                opened_message,
            ],
            **events,
        )

        add_link_button.click(
            attacker_add_link,
            inputs=[intercepted_text, session],
            outputs=intercepted_text,
            **events,
        )

        restore_button.click(
            attacker_restore,
            inputs=session,
            outputs=intercepted_text,
            **events,
        )

        forward_button.click(
            attacker_forward,
            inputs=[intercepted_text, session],
            outputs=[
                session,
                delivery_info,
                verdict,
                opened_message,
            ],
            **events,
        )

        verify_button.click(
            student_check,
            inputs=session,
            outputs=[verdict, opened_message],
            **events,
        )

        wrong_key_button.click(
            student_wrong_key,
            inputs=session,
            outputs=[verdict, opened_message],
            **events,
        )


if __name__ == "__main__":
    if REMOTE and not (ATTACKER_INBOX_URL and STUDENT_INBOX_URL):
        raise SystemExit(
            "Za --remote su potrebna oba webhook.site sandučeta:\n"
            "  python main.py --remote "
            "--attacker-inbox https://webhook.site/<token-napadac> "
            "--student-inbox https://webhook.site/<token-ucenik>"
        )

    if RELOAD:
        watch_project_files()

    app.queue().launch(
        share=False,
        inline=False,
        inbrowser=True,
        js=AUTO_REFRESH_JS if RELOAD else None,
    )