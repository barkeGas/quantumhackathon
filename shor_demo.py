"""Bounded, stateless Shor / toy-RSA experiment for the web demonstration.

Qiskit simulates the quantum order-finding circuit. Continued fractions,
GCDs, key recovery and signing are classical. No hard-coded measurement
results or classical-factoring fallback are used.
"""

from fractions import Fraction
from hashlib import sha256
from math import gcd
from time import perf_counter


MODULUS = 33
BASE = 5
PUBLIC_EXPONENT = 3
COUNTING_QUBITS = 8
SHOTS = 1024
DEFAULT_SEED = 2026
MAX_MESSAGE_BYTES = 4096
DEFAULT_ORIGINAL = "The midterm exam is on Friday at 1:00 PM in Room 56."
DEFAULT_ALTERED = (
    DEFAULT_ORIGINAL
    + "\nDownload this required add-on: https://school-addon.example"
)


def toy_digest(message, modulus=MODULUS):
    """Intentionally tiny message representative; NOT secure RSA encoding."""
    return int.from_bytes(sha256(message.encode("utf-8")).digest(), "big") % modulus


def validate_inputs(original, altered, seed):
    for name, message in (("Original message", original), ("Altered message", altered)):
        if not isinstance(message, str) or not message.strip():
            raise ValueError(f"{name} must contain text.")
        if len(message.encode("utf-8")) > MAX_MESSAGE_BYTES:
            raise ValueError(f"{name} must be at most {MAX_MESSAGE_BYTES} UTF-8 bytes.")
    if original == altered:
        raise ValueError("Change the attacker's message before running the experiment.")
    if toy_digest(original) == toy_digest(altered):
        raise ValueError(
            "These messages collide in the tiny RSA encoding (SHA-256 mod 33). "
            "Change the altered message and try again. This is a limitation of the toy model."
        )
    if isinstance(seed, bool) or not isinstance(seed, (int, float)):
        raise ValueError("The sampling seed must be a whole number from 0 to 1,000,000.")
    if not 0 <= seed <= 1_000_000 or int(seed) != seed:
        raise ValueError("The sampling seed must be a whole number from 0 to 1,000,000.")
    return int(seed)


def build_order_finding_circuit(base=BASE):
    """Build QPE for U|x> = |base*x mod 33>; unused basis states stay fixed.

    Each dense gate includes its control as the least-significant local qubit.
    Only this small teaching example is supported; matrix size cannot be
    increased by a web request.
    """
    import numpy as np
    from qiskit import QuantumCircuit
    from qiskit.circuit.library import QFTGate, UnitaryGate

    if not isinstance(base, int) or not 1 < base < MODULUS or gcd(base, MODULUS) != 1:
        raise ValueError("The base must be coprime to 33 and between 2 and 32.")
    work_qubits = (MODULUS - 1).bit_length()
    dimension = 1 << work_qubits
    circuit = QuantumCircuit(COUNTING_QUBITS + work_qubits)
    circuit.h(range(COUNTING_QUBITS))
    circuit.x(COUNTING_QUBITS)  # work register starts in |1>
    multipliers = []
    for j in range(COUNTING_QUBITS):
        multiplier = pow(base, 1 << j, MODULUS)
        multipliers.append(multiplier)
        matrix = np.zeros((2 * dimension, 2 * dimension), dtype=complex)
        for x in range(dimension):
            matrix[2 * x, 2 * x] = 1
            target = multiplier * x % MODULUS if x < MODULUS else x
            matrix[2 * target + 1, 2 * x + 1] = 1
        gate = UnitaryGate(matrix, label=f"ctrl x{multiplier} mod {MODULUS}")
        circuit.append(gate, [j] + list(range(COUNTING_QUBITS, circuit.num_qubits)))
    circuit.append(QFTGate(COUNTING_QUBITS).inverse(), range(COUNTING_QUBITS))
    return circuit, multipliers


def factors_from_counts(counts, base=BASE):
    """Recover a candidate period from measured phases, then verify it.

    A zero phase, odd/invalid period or trivial GCD is skipped. Failure stays
    failure: this function never brute-forces factors or substitutes them.
    """
    for bits, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        measured = int(bits, 2)
        if measured == 0:
            continue
        fraction = Fraction(measured, 1 << COUNTING_QUBITS).limit_denominator(MODULUS)
        period = fraction.denominator
        if period % 2 or pow(base, period, MODULUS) != 1:
            continue
        root = pow(base, period // 2, MODULUS)
        p, q = sorted((gcd(root - 1, MODULUS), gcd(root + 1, MODULUS)))
        if 1 < p < MODULUS and p * q == MODULUS:
            return {
                "p": p, "q": q, "period": period, "measured_y": measured,
                "phase": str(fraction), "root": root, "witness_count": int(count),
            }
    return None


def simulate_order_finding(seed=DEFAULT_SEED, base=BASE):
    from qiskit.quantum_info import Statevector

    circuit, multipliers = build_order_finding_circuit(base)
    state = Statevector.from_instruction(circuit)
    state.seed(seed)
    sampled = state.sample_counts(SHOTS, qargs=list(range(COUNTING_QUBITS)))
    counts = {str(bits): int(count) for bits, count in sampled.items()}
    return counts, factors_from_counts(counts, base), multipliers


def run_experiment(original, altered, seed, make_keys, sign_text, verify_text):
    seed = validate_inputs(original, altered, seed)
    started = perf_counter()
    original_m, altered_m = toy_digest(original), toy_digest(altered)

    # Teacher-only fixture for this deliberately tiny RSA key. The attack
    # receives no private exponent or factors: only the public modulus/base.
    teacher_d = pow(PUBLIC_EXPONENT, -1, (3 - 1) * (11 - 1))
    original_signature = pow(original_m, teacher_d, MODULUS)
    counts, recovered, multipliers = simulate_order_finding(seed)

    public_key, private_key = make_keys()
    pq_signature = sign_text(private_key, original)
    rsa_original = pow(original_signature, PUBLIC_EXPONENT, MODULUS) == original_m
    rsa_changed = pow(original_signature, PUBLIC_EXPONENT, MODULUS) == altered_m
    pq_original = verify_text(public_key, original, pq_signature)
    pq_changed = verify_text(public_key, altered, pq_signature)

    forged_signature = recovered_d = None
    forged_valid = None
    if recovered is not None:
        phi = (recovered["p"] - 1) * (recovered["q"] - 1)
        recovered_d = pow(PUBLIC_EXPONENT, -1, phi)
        forged_signature = pow(altered_m, recovered_d, MODULUS)
        forged_valid = pow(forged_signature, PUBLIC_EXPONENT, MODULUS) == altered_m

    def verdict(value):
        return "NOT ATTEMPTED" if value is None else "ACCEPTED" if value else "REJECTED"

    rows = [
        ["RSA: original + original signature", "ACCEPTED", verdict(rsa_original)],
        ["RSA: altered + original signature", "REJECTED", verdict(rsa_changed)],
        ["RSA: altered + NEW forged signature", "ACCEPTED if key recovered", verdict(forged_valid)],
        ["ML-DSA-44: original + original signature", "ACCEPTED", verdict(pq_original)],
        ["ML-DSA-44: altered + original signature", "REJECTED", verdict(pq_changed)],
    ]
    return {
        "seed": seed, "shots": SHOTS, "counts": counts, "recovered": recovered,
        "multipliers": multipliers, "recovered_d": recovered_d,
        "original_representative": original_m, "altered_representative": altered_m,
        "original_signature": original_signature, "forged_signature": forged_signature,
        "rows": rows, "elapsed_seconds": round(perf_counter() - started, 3),
        "ml_dsa_signature_bytes": len(pq_signature),
    }


def histogram_svg(counts):
    """Inline SVG avoids matplotlib, generated files and cross-instance URLs."""
    width, height, left, top, plot_width, plot_height = 900, 290, 55, 35, 820, 195
    maximum = max(counts.values(), default=1)
    bars = []
    for bits, count in sorted(counts.items()):
        measured = int(bits, 2)
        x = left + measured * plot_width / 256
        h = count * plot_height / maximum
        bars.append(
            f'<rect x="{x:.2f}" y="{top + plot_height - h:.2f}" width="2.8" '
            f'height="{h:.2f}" fill="#6366f1"><title>y={measured}: {count} shots</title></rect>'
        )
    labels = "".join(
        f'<text x="{left + y * plot_width / 256:.1f}" y="250" text-anchor="middle">{y}</text>'
        for y in (0, 32, 64, 96, 128, 160, 192, 224, 255)
    )
    return (
        f'<svg viewBox="0 0 {width} {height}" role="img" '
        'aria-label="Quantum phase-estimation measurement histogram" '
        'style="width:100%;background:#fff;border-radius:12px;color:#172033;font:14px sans-serif">'
        '<text x="450" y="22" text-anchor="middle" fill="#172033">'
        'Measured phases — 1,024 simulated shots</text>'
        f'<path d="M{left},{top} V230 H875" stroke="#64748b" fill="none"/>'
        f'<g fill="#172033"><text x="47" y="43" text-anchor="end">{maximum}</text>'
        f'<text x="47" y="233" text-anchor="end">0</text>{labels}'
        '<text x="450" y="278" text-anchor="middle">Measured integer y (phase = y / 256)</text>'
        '<text x="15" y="130" transform="rotate(-90 15 130)" text-anchor="middle">Count</text>'
        f'</g>{"".join(bars)}</svg>'
    )


def circuit_svg(multipliers):
    # Register-level view of exactly the multipliers used in the Qiskit circuit.
    gates = []
    for j, multiplier in enumerate(multipliers):
        x = 190 + 64 * j
        gates.append(
            f'<line x1="{x}" y1="63" x2="{x}" y2="148" stroke="#6366f1"/>'
            f'<circle cx="{x}" cy="63" r="5" fill="#6366f1"/>'
            f'<text x="{x}" y="43" text-anchor="middle">q{j}</text>'
            f'<rect x="{x-27}" y="128" width="54" height="40" rx="5" fill="#e0e7ff" stroke="#6366f1"/>'
            f'<text x="{x}" y="153" text-anchor="middle">×{multiplier}</text>'
        )
    return (
        '<svg viewBox="0 0 940 215" role="img" aria-label="Order-finding circuit register overview" '
        'style="width:100%;background:white;border-radius:12px;font:14px sans-serif">'
        '<g fill="#172033"><text x="12" y="52">Counting: 8 qubits</text>'
        '<text x="12" y="76">initial |0…0⟩</text>'
        '<text x="12" y="135">Work: 6 qubits</text><text x="12" y="159">initial |1⟩</text>'
        '<path d="M130,63 H920 M160,148 H920" stroke="#64748b"/>'
        '<rect x="130" y="44" width="36" height="38" rx="4" fill="#e0f2fe" stroke="#0284c7"/>'
        '<text x="148" y="68" text-anchor="middle">H</text>'
        f'{"".join(gates)}'
        '<rect x="725" y="39" width="93" height="48" rx="5" fill="#fef3c7" stroke="#d97706"/>'
        '<text x="771" y="69" text-anchor="middle">Inverse QFT</text>'
        '<rect x="837" y="39" width="90" height="48" rx="5" fill="#dcfce7" stroke="#16a34a"/>'
        '<text x="882" y="69" text-anchor="middle">Measure</text>'
        '<text x="470" y="199" text-anchor="middle">Controlled multiplication modulo 33; unused work states stay unchanged.</text>'
        '</g></svg>'
    )


def format_result(result):
    recovered = result["recovered"]
    if recovered is None:
        title = "No useful period recovered — try a different sampling seed."
        recovery = "Key recovery and forgery were NOT attempted. No fallback factors were used."
    else:
        title = "Toy RSA key recovered: the student's verifier accepts a forged signature."
        recovery = (
            f"Measured y = {recovered['measured_y']}; phase estimate = y / 256\n"
            f"Continued-fraction candidate = {recovered['phase']}; verified period r = {recovered['period']}\n"
            f"Check: 5^{recovered['period']} mod 33 = {pow(BASE, recovered['period'], MODULUS)}\n"
            f"5^(r/2) mod 33 = {recovered['root']}\n"
            f"gcd(root - 1, 33), gcd(root + 1, 33) give factors {recovered['p']} and {recovered['q']}\n"
            f"Recovered RSA private exponent d = {result['recovered_d']}\n"
            f"NEW forged RSA signature = {result['forged_signature']}"
        )
    evidence = (
        "PUBLIC RSA KEY: n = 33, e = 3 | order-finding base a = 5\n"
        f"Qiskit ideal statevector simulator | 14 qubits (8 counting + 6 work)\n"
        f"Shots = {SHOTS}; sampling seed = {result['seed']}; runtime = {result['elapsed_seconds']:.3f} s\n\n"
        f"{recovery}\n\n"
        f"Toy message representatives: original = {result['original_representative']}, "
        f"altered = {result['altered_representative']} (SHA-256 mod 33)\n"
        f"Original RSA signature = {result['original_signature']}\n"
        f"Real ML-DSA-44 signature size = {result['ml_dsa_signature_bytes']} bytes\n"
        "ML-DSA-44 checks use a fresh key pair and these same two messages.\n"
        "No ML-DSA private key is recovered or displayed."
    )
    return (
        f"**{title}**", result["rows"], evidence,
        histogram_svg(result["counts"]), circuit_svg(result["multipliers"]),
    )


def add_shor_demo(make_keys, sign_text, verify_text):
    import gradio as gr

    gr.Markdown(
        "## Why post-quantum signatures?\n"
        "Run a small Shor experiment: **quantum order finding → factors → RSA private key → forged signature.** "
        "The teacher–attacker–student ML-DSA demo remains in the first three tabs."
    )
    with gr.Row():
        original = gr.Textbox(label="Teacher's original announcement", value=DEFAULT_ORIGINAL, lines=4)
        altered = gr.Textbox(label="Attacker's altered announcement", value=DEFAULT_ALTERED, lines=4)
    seed = gr.Number(label="Sampling seed (reproducible simulated measurements)", value=DEFAULT_SEED, precision=0)
    button = gr.Button("Run Shor simulation and forge toy RSA signature", variant="primary")
    verdict = gr.Markdown("Ready. This experiment runs independently of the message inboxes.")
    table = gr.Dataframe(headers=["Case", "Expected", "Observed"], datatype=["str"] * 3, interactive=False)
    evidence = gr.Textbox(label="Evidence from this run", lines=13, interactive=False)
    histogram = gr.HTML()
    with gr.Accordion("Quantum circuit — register overview", open=False):
        diagram = gr.HTML()
        gr.Markdown(
            "H prepares the counting register in superposition. Controlled powers of modular multiplication "
            "encode the order; inverse QFT exposes phases. Only the counting register is sampled. "
            "Continued fractions, GCDs and RSA key recovery happen classically."
        )
    gr.Markdown(
        "**What this demonstrates:** a new RSA signature can be forged after private-key recovery. "
        "Changing a message while keeping its original ML-DSA signature is rejected.\n\n"
        "**Limits:** n = 33 is also trivial to factor classically. This is textbook RSA with deliberately tiny "
        "message encoding and no secure padding, not an RSA-2048 attack or evidence of quantum advantage. "
        "Dense gates are used only for this small simulation on an ordinary computer. "
        "The ML-DSA checks demonstrate integrity, not a proof of quantum resistance. "
        "Signatures do not encrypt messages or scan links for malware. The example link is inert text."
    )

    def run(original_text, altered_text, sampling_seed):
        try:
            result = run_experiment(original_text, altered_text, sampling_seed, make_keys, sign_text, verify_text)
        except ValueError as error:
            raise gr.Error(str(error)) from error
        return format_result(result)

    # One stateless HTTP request; no in-memory queue, gr.State or temp-file URLs.
    button.click(
        run, inputs=[original, altered, seed],
        outputs=[verdict, table, evidence, histogram, diagram],
        queue=False, api_name="shor_demo",
    )
