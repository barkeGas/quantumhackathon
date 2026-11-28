import gradio as gr
from pqcrypto.sign import ml_dsa_44
from html import escape


# ─── Kriptografija ──────────────────────────────────────────────

def make_keys():
    if hasattr(ml_dsa_44, "keygen"):
        return ml_dsa_44.keygen()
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


# ─── Grafički interfejs ─────────────────────────────────────────

with gr.Blocks(title="Trust the Message") as app:
    session = gr.State(None)

    gr.Markdown(
        "# 🔐 Trust the Message\n"
        "### Nastavnik → Napadač → Učenik\n"
        "Demonstracija digitalnog potpisivanja pomoću ML-DSA-44."
    )

    with gr.Row():
        with gr.Column():
            gr.Markdown("## 👨‍🏫 1. Nastavnik")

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

            gr.Markdown(
                "Privatni ključ ostaje u pozadini. "
                "Posle izmene obaveštenja potrebno je novo potpisivanje."
            )

        with gr.Column():
            gr.Markdown("## 🕵️ 2. Napadač")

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

        with gr.Column():
            gr.Markdown("## 🎓 3. Učenik")

            delivery_info = gr.Textbox(
                label="Prijem poruke",
                value="Nema primljene poruke.",
                interactive=False,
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
        )

    events = {
        "concurrency_id": "school_demo",
        "concurrency_limit": 1,
    }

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
    app.queue().launch(
        share=False,
        inline=False,
        inbrowser=True,
    )