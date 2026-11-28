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
        help="multiple computers: relay messages through webhook.site inboxes",
    )
    parser.add_argument(
        "--attacker-inbox",
        default=os.getenv("ATTACKER_INBOX_URL", DEFAULT_ATTACKER_INBOX),
        help="webhook.site URL for the attacker inbox",
    )
    parser.add_argument(
        "--student-inbox",
        default=os.getenv("STUDENT_INBOX_URL", DEFAULT_STUDENT_INBOX),
        help="webhook.site URL for the student inbox",
    )
    parser.add_argument(
        "--webhook-base",
        default=os.getenv("WEBHOOK_BASE", "https://webhook.site"),
        help="base URL of the webhook.site service",
    )
    parser.add_argument(
        "--role",
        choices=("all", "professor", "attacker", "student"),
        default=os.getenv("QFF_ROLE", "all").strip().lower() or "all",
        help="role to display in --remote mode",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="automatically reload when a .py/.css file changes",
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
from shor_demo import add_shor_demo


def watch_project_files():
    """Dodiruje stamp fajl kad se promeni neki fajl projekta."""
    if os.environ.get("_QFF_WATCHING"):
        return
    os.environ["_QFF_WATCHING"] = "1"
    print(f"[dev] Hot reload enabled — watching .py/.css in {PROJECT_DIR}", flush=True)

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

DEFAULT_MESSAGE = "The midterm exam is on Friday at 1:00 PM in Room 56."
FAKE_LINK = "https://school-addon.example"


def status_box(title, detail, color="#475569"):
    return (
        f'<div style="padding:16px;border:2px solid {color};'
        f'border-radius:12px;">'
        f'<strong style="color:{color}">{escape(title)}</strong>'
        f'<p style="margin-bottom:0">{escape(detail)}</p>'
        f'</div>'
    )


WAITING = status_box(
    "WAITING",
    "The teacher needs to sign and send an announcement first."
)

STUDENT_READY = status_box(
    "READY",
    "Choose a message and click “Verify & Open”.",
)


def require_signed(state):
    if state is None or state.get("signature") is None:
        raise gr.Error("Click “Sign & Send” first.")


def teacher_send(text, state):
    if not text.strip():
        raise gr.Error("Please enter an announcement.")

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
        "Algorithm: ML-DSA-44\n"
        f"Public key: {len(new_state['public_key'])} bytes\n"
        f"Signature: {len(signature)} bytes\n"
        f"Signature prefix: {signature.hex()[:32]}..."
    )

    return (
        new_state,
        text,
        evidence,
        "No message received yet.",
        WAITING,
        "",
    )


def attacker_add_link(text, state):
    require_signed(state)
    return (
        text
        + "\n\nBefore the exam, download this required add-on:\n"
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
        "Message arrived. The signature has not been verified yet.",
        status_box(
            "UNVERIFIED",
            "Click “Verify & Open”.",
            "#b45309",
        ),
        "",
    )


def student_check(state, wrong_key=False):
    require_signed(state)

    packet = state.get("received")
    if packet is None:
        raise gr.Error("Forward the message to the student first.")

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
                "✅ ACCEPTED — valid signature",
                "The message matches the signature and the trusted "
                "teacher’s public key.",
                "#15803d",
            ),
            packet["message"],
        )

    detail = (
        "Verification was intentionally run with a wrong public key."
        if wrong_key
        else
        "The message, signature and expected public key do not match "
        "each other. The content was not opened."
    )

    return (
        status_box(
            "⛔ REJECTED — invalid signature",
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
            f"{prefix}: webhook.site rate limit reached (429). "
            "Wait a minute and try again."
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
            "The original is signed. The signature is forwarded unchanged — "
            "the attacker role has no access to the private key."
        )
    return "The original is unsigned."


def teacher_send_remote(text):
    if not text.strip():
        raise gr.Error("Please enter an announcement.")

    signature = sign_text(PROFESSOR_SECRET_KEY, text)
    signature_b64 = base64.b64encode(signature).decode("ascii")

    try:
        post_envelope(ATTACKER_INBOX_URL, text, signature_b64)
    except Exception as error:
        raise gr.Error(inbox_error("Sending failed", error)) from error

    evidence = (
        "Mode: webhook.site\n"
        "Algorithm: ML-DSA-44\n"
        f"Public key: {len(PROFESSOR_PUBLIC_KEY)} bytes\n"
        f"Signature: {len(signature)} bytes\n"
        f"Signature prefix: {signature.hex()[:32]}..."
    )
    return evidence, status_box(
        "SENT",
        "The message was sent to the attacker inbox. "
        "The attacker should click “Refresh Inbox”.",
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
                "ERROR",
                inbox_error("Attacker inbox", error),
                "#b91c1c",
            ),
        )

    if not items:
        return (
            gr.update(choices=[], value=None),
            "",
            "",
            status_box(
                "EMPTY",
                "The inbox is empty. The teacher has not sent a message yet.",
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
            "REFRESHED",
            f"Messages in this inbox: {len(items)}.",
            "#15803d",
        ),
    )


def attacker_pick_remote(value):
    envelope = parse_envelope(value)
    if envelope is None:
        return gr.update(), ""
    return envelope["text"], attacker_note(envelope)


def attacker_add_link_remote(text):
    return text + "\n\nBefore the exam, download this required add-on:\n" + FAKE_LINK


def attacker_restore_remote(value):
    envelope = parse_envelope(value)
    if envelope is None:
        raise gr.Error("Refresh the inbox and select a message first.")
    return envelope["text"]


def attacker_forward_remote(text, value):
    envelope = parse_envelope(value)
    if envelope is None:
        raise gr.Error("Refresh the inbox and select a message first.")

    try:
        post_envelope(STUDENT_INBOX_URL, text, envelope.get("signature"))
    except Exception as error:
        raise gr.Error(inbox_error("Sending failed", error)) from error

    return status_box(
        "FORWARDED",
        "The message was sent to the student inbox. "
        "The student should click “Refresh Inbox”.",
        "#15803d",
    )


def student_refresh_remote():
    try:
        items = fetch_envelopes(STUDENT_INBOX_URL)
    except Exception as error:
        return (
            gr.update(choices=[], value=None),
            status_box(
                "ERROR",
                inbox_error("Student inbox", error),
                "#b91c1c",
            ),
            gr.update(),
            gr.update(),
        )

    if not items:
        return (
            gr.update(choices=[], value=None),
            status_box(
                "EMPTY",
                "The inbox is empty. The attacker has not forwarded a message yet.",
                "#475569",
            ),
            WAITING,
            "",
        )

    choices = envelope_choices(items)
    return (
        gr.update(choices=choices, value=choices[0][1]),
        status_box(
            "REFRESHED",
            f"Messages in this inbox: {len(items)}.",
            "#15803d",
        ),
        STUDENT_READY,
        "",
    )


def student_check_remote(value, wrong_key=False):
    envelope = parse_envelope(value)
    if envelope is None:
        raise gr.Error("Refresh the inbox and select a message first.")

    signature_b64 = envelope.get("signature")
    if not signature_b64:
        return (
            status_box(
                "⛔ REJECTED — unsigned message",
                "The message has no signature and cannot be accepted.",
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
                "✅ ACCEPTED — valid signature",
                "The message matches the signature and the trusted "
                "teacher’s public key.",
                "#15803d",
            ),
            envelope["text"],
        )

    detail = (
        "Verification was intentionally run with a wrong public key."
        if wrong_key
        else
        "The message, signature and expected public key do not match "
        "each other. The content was not opened."
    )
    return (
        status_box("⛔ REJECTED — invalid signature", detail, "#b91c1c"),
        "",
    )


def student_wrong_key_remote(value):
    return student_check_remote(value, wrong_key=True)


# ─── Grafički interfejs ─────────────────────────────────────────

with gr.Blocks(title="Trust the Message") as app:
    session = gr.State(None)

    header = (
        "# 🔐 Trust the Message\n"
        "### Teacher → Attacker → Student\n"
        "A demonstration of post-quantum digital signatures using ML-DSA-44."
    )
    if REMOTE:
        header += (
            "\n\n**Multi-computer mode.** Messages travel through "
            "webhook.site inboxes. The student trusts a preconfigured "
            "teacher public key."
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
            "👨‍🏫 1. Teacher",
            id="professor",
            visible="professor" in active_roles,
        ):
            gr.Markdown(
                "Write an announcement and sign it with the private key."
            )

            teacher_text = gr.Textbox(
                label="Announcement",
                value=DEFAULT_MESSAGE,
                lines=6,
            )

            sign_button = gr.Button(
                "Sign & Send",
                variant="primary",
            )

            signature_info = gr.Textbox(
                label="Signature Details",
                lines=4,
                interactive=False,
            )

            prof_status = gr.HTML(visible=REMOTE)

            gr.Markdown(
                "The private key stays in the server-side demo. "
                "After editing the announcement, sign it again."
            )

        with gr.Tab(
            "🕵️ 2. Attacker",
            id="attacker",
            visible="attacker" in active_roles,
        ):
            gr.Markdown(
                "Click **Refresh Inbox** to retrieve a message from "
                "webhook.site, edit the text and forward it — "
                "the original signature stays unchanged."
                if REMOTE
                else
                "The intercepted message comes from the **Teacher** tab. "
                "Edit the text and forward it — the original signature stays unchanged."
            )

            attacker_refresh_button = gr.Button(
                "Refresh Inbox (webhook.site)",
                visible=REMOTE,
            )

            attacker_choices = gr.Dropdown(
                label="Intercepted Messages",
                choices=[],
                interactive=True,
                visible=REMOTE,
            )

            attacker_note_box = gr.Markdown(visible=REMOTE)
            attacker_status = gr.HTML(visible=REMOTE)

            intercepted_text = gr.Textbox(
                label="Intercepted Message — edit text",
                placeholder="The signed announcement will appear here.",
                lines=6,
                interactive=True,
            )

            add_link_button = gr.Button("Inject Fake Link")
            restore_button = gr.Button("Restore Original Message")

            forward_button = gr.Button(
                "Forward to Student",
                variant="primary",
            )

            gr.Markdown(
                "**The signature stays unchanged.** "
                "The attacker role cannot access the teacher’s private key.\n\n"
                "Forward the message again after each edit."
            )

        with gr.Tab(
            "🎓 3. Student",
            id="student",
            visible="student" in active_roles,
        ):
            gr.Markdown(
                "Click **Refresh Inbox**, select a message and verify its "
                "signature using the school’s trusted public key."
                if REMOTE
                else
                "The received message comes from the **Attacker** tab. "
                "Verify the signature using the school’s trusted public key."
            )

            trusted_key_info = gr.Markdown(
                (
                    f"**Trusted teacher public key** — SHA-256: "
                    f"`{PROFESSOR_FINGERPRINT}…`\n\n"
                    "The school provisions this key through a trusted channel, "
                    "separately from the message delivery channel."
                    if REMOTE
                    else ""
                ),
                visible=REMOTE,
            )

            student_refresh_button = gr.Button(
                "Refresh Inbox (webhook.site)",
                visible=REMOTE,
            )

            student_choices = gr.Dropdown(
                label="Received Messages",
                choices=[],
                interactive=True,
                visible=REMOTE,
            )

            student_status = gr.HTML(visible=REMOTE)

            delivery_info = gr.Textbox(
                label="Message Delivery",
                value="No message received yet.",
                interactive=False,
                visible=not REMOTE,
            )

            verify_button = gr.Button(
                "Verify & Open",
                variant="primary",
            )

            verdict = gr.HTML(WAITING)

            opened_message = gr.Textbox(
                label="Opened, Verified Message",
                lines=6,
                interactive=False,
            )

            wrong_key_button = gr.Button(
                "Test: Verify with Wrong Key"
            )

        with gr.Tab("⚛ 4. Shor’s Attack Lab", id="shor"):
            add_shor_demo(make_keys, sign_text, verify_text)

    with gr.Accordion("How Does This Demo Work?", open=False):
        gr.Markdown(
            """
- The teacher signs the exact message content with a private key.
- The attacker role can edit the text but cannot sign with the teacher’s key.
- The student checks the received text and signature with a trusted public key.
- Verification uses cryptography, not comparison with a saved original message.
- A signature does not encrypt a message or detect malware.
- If the teacher signs malicious content, its signature will still be valid.
- The fake link is fictional and displayed as plain text.
- The three roles simulate interception; this is not a real network attack.
- Remote-mode keys in keys_data.py are public teaching fixtures, including the private key. They provide no real identity protection.
- The Shor tab is an independent toy-RSA experiment; it never modifies the ML-DSA inboxes or keys.
"""
            + (
                "- In `--remote` mode, messages really travel through "
                "webhook.site. These are public demo inboxes: do not send secrets."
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
            "Both webhook.site inboxes are required for --remote:\n"
            "  python main.py --remote "
            "--attacker-inbox https://webhook.site/<attacker-token> "
            "--student-inbox https://webhook.site/<student-token>"
        )

    if RELOAD:
        watch_project_files()

    app.queue().launch(
        share=False,
        inline=False,
        inbrowser=True,
        js=AUTO_REFRESH_JS if RELOAD else None,
    )