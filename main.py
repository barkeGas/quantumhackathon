import hashlib
from html import escape
import gradio as gr
from pqcrypto.sign import ml_dsa_44


# ─── Cryptography ───────────────────────────────────────────────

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
        result = ml_dsa_44.verify(
            public_key, message.encode("utf-8"), signature
        )
        return True if result is None else bool(result)
    except Exception:
        return False


# ─── Interactive ML-DSA-44 Visual Guide (FIPS 204) ──────────────

GAMMA1 = 1 << 17         # 131,072
TAU = 39                 # number of ±1 coefficients in challenge c
ETA = 2
BETA = TAU * ETA         # 78
Z_BOUND = GAMMA1 - BETA  # 130,994
OMEGA = 80               # max number of hints
K, L, N = 4, 4, 256
TOTAL_STEPS = 5

STEP_TITLES = [
    "1. Keys",
    "2. Message & Challenge",
    "3. Lattice & Mask",
    "4. Anatomy (2,420 B)",
    "5. Verification",
]


def parse_ml_dsa_44_sig(sig: bytes):
    """Unpacks an ML-DSA-44 signature (2,420 B) into c_tilde, z, and hints."""
    if not sig or len(sig) != 2420:
        return None

    c_tilde = sig[:32]
    z_bytes = sig[32:2336]
    z_flat = []

    for poly_idx in range(L):
        chunk = z_bytes[poly_idx * 576 : (poly_idx + 1) * 576]
        for i in range(0, 576, 9):
            b = chunk[i : i + 9]
            c0 = b[0] | (b[1] << 8) | ((b[2] & 0x03) << 16)
            c1 = (b[2] >> 2) | (b[3] << 6) | ((b[4] & 0x0F) << 14)
            c2 = (b[4] >> 4) | (b[5] << 4) | ((b[6] & 0x3F) << 12)
            c3 = (b[6] >> 6) | (b[7] << 2) | (b[8] << 10)
            z_flat.extend(
                (GAMMA1 - c0, GAMMA1 - c1, GAMMA1 - c2, GAMMA1 - c3)
            )

    h_bytes = sig[2336:]
    hints = []
    prev = 0
    for i in range(K):
        end = h_bytes[OMEGA + i]
        if end < prev or end > OMEGA:
            hints.append([])
        else:
            hints.append(list(h_bytes[prev:end]))
            prev = end

    return {
        "c_tilde": c_tilde,
        "z_flat": z_flat,
        "z_min": min(z_flat),
        "z_max": max(z_flat),
        "z_inf": max(abs(v) for v in z_flat),
        "hints": hints,
        "hint_count": sum(len(row) for row in hints),
    }


def sample_in_ball(c_tilde: bytes):
    """FIPS 204 SampleInBall: expands 32-byte c̃ into sparse polynomial c (39 ±1s)."""
    stream = hashlib.shake_256(c_tilde).digest(512)
    signs = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * N
    for i in range(N - TAU, N):
        while pos < len(stream):
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        else:
            j = i
        c[i] = c[j]
        c[j] = 1 - 2 * (signs & 1)
        signs >>= 1
    return c


def _svg_challenge_poly(c_coeffs):
    """SVG visualization of the 256 coefficients of sparse polynomial c (+1 green, -1 red)."""
    bars = []
    w = 512
    for idx, val in enumerate(c_coeffs):
        x = idx * 2
        if val == 1:
            bars.append(
                f'<rect x="{x}" y="8" width="2" height="22" fill="#22c55e" />'
            )
        elif val == -1:
            bars.append(
                f'<rect x="{x}" y="30" width="2" height="22" fill="#f43f5e" />'
            )
    return f"""
    <svg viewBox="0 0 {w} 60" style="width:100%;height:64px;background:#0f172a;border-radius:8px;">
      <line x1="0" y1="30" x2="{w}" y2="30" stroke="#334155" stroke-width="1"/>
      {''.join(bars)}
    </svg>
    """


def _svg_rejection_axis(z_flat):
    """SVG visualization of the safe zone ±(γ₁-β) with live coefficients of vector z."""
    w, h = 560, 96
    pad = 24
    span = w - 2 * pad
    danger_px = 46

    def map_x(val):
        ratio = max(-1.0, min(1.0, val / Z_BOUND))
        inner_left = pad + danger_px
        inner_span = span - 2 * danger_px
        return inner_left + (ratio + 1.0) * 0.5 * inner_span

    dots = []
    step = max(1, len(z_flat) // 160)
    for i, val in enumerate(z_flat[::step]):
        cx = map_x(val)
        cy = 34 + (i % 7) * 4.2
        dots.append(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="2.3" '
            f'fill="#38bdf8" opacity="0.78" />'
        )

    return f"""
    <svg viewBox="0 0 {w} {h}" style="width:100%;height:105px;background:#0f172a;border-radius:10px;">
      <rect x="{pad}" y="22" width="{danger_px}" height="46" rx="4" fill="#7f1d1d" opacity="0.85"/>
      <rect x="{w - pad - danger_px}" y="22" width="{danger_px}" height="46" rx="4" fill="#7f1d1d" opacity="0.85"/>
      <rect x="{pad + danger_px}" y="22" width="{span - 2 * danger_px}" height="46" fill="#064e3b" opacity="0.55"/>
      <line x1="{w/2}" y1="18" x2="{w/2}" y2="72" stroke="#64748b" stroke-dasharray="3,3"/>
      <line x1="{pad + danger_px}" y1="18" x2="{pad + danger_px}" y2="74" stroke="#f87171" stroke-width="1.5"/>
      <line x1="{w - pad - danger_px}" y1="18" x2="{w - pad - danger_px}" y2="74" stroke="#f87171" stroke-width="1.5"/>
      {''.join(dots)}
      <text x="{pad + 4}" y="15" fill="#fca5a5" font-size="10">REJECT</text>
      <text x="{w - pad - 44}" y="15" fill="#fca5a5" font-size="10">REJECT</text>
      <text x="{w/2}" y="15" fill="#86efac" font-size="10" text-anchor="middle">SAFE ZONE: ±(γ₁ − β) = ±130,994</text>
      <text x="{pad}" y="88" fill="#94a3b8" font-size="10">−γ₁</text>
      <text x="{w/2}" y="88" fill="#94a3b8" font-size="10" text-anchor="middle">0</text>
      <text x="{w - pad}" y="88" fill="#94a3b8" font-size="10" text-anchor="end">+γ₁</text>
    </svg>
    """


def _svg_hint_matrix(hints):
    """SVG 4x256 matrix showing actual hint positions inside the signature."""
    w, row_h = 512, 16
    cells = []
    for r, indices in enumerate(hints):
        y = 8 + r * (row_h + 4)
        cells.append(
            f'<rect x="0" y="{y}" width="{w}" height="{row_h}" rx="3" fill="#1e293b"/>'
        )
        for idx in indices:
            x = idx * 2
            cells.append(
                f'<rect x="{x}" y="{y + 1}" width="2.5" height="{row_h - 2}" fill="#f59e0b"/>'
            )
    return f"""
    <svg viewBox="0 0 {w} 92" style="width:100%;height:92px;background:#0f172a;border-radius:8px;padding:2px;">
      {''.join(cells)}
    </svg>
    """


def _demo_css():
    return """
    <style>
      div.mldsa-shell {
        background: #0b1120;
        color: #ffffff !important;
        border: 1px solid #334155;
        border-radius: 16px;
        padding: 22px;
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        animation: mldsaFade 0.28s ease-out;
      }
      div.mldsa-shell *:not([style*="color:"]) {
        color: #ffffff !important;
      }
      div.mldsa-shell [style*="color:#94a3b8"],
      div.mldsa-shell [style*="color:#cbd5e1"] {
        color: #e2e8f0 !important;
      }
      div.mldsa-shell svg text {
        fill: #ffffff !important;
      }
      @keyframes mldsaFade {
        from { opacity: 0; transform: translateY(5px); }
        to { opacity: 1; transform: translateY(0); }
      }
      @keyframes mldsaFlow {
        to { stroke-dashoffset: -24; }
      }
      .mldsa-flow-line {
        stroke-dasharray: 6 6;
        animation: mldsaFlow 1.1s linear infinite;
      }
      .mldsa-stepper {
        display: flex; gap: 8px; flex-wrap: wrap;
        margin-bottom: 18px; padding-bottom: 14px;
        border-bottom: 1px solid #334155;
      }
      div.mldsa-shell .mldsa-pill {
        flex: 1; min-width: 115px; text-align: center;
        padding: 7px 10px; border-radius: 999px; font-size: 12px; font-weight: 600;
        background: #1e293b; color: #ffffff !important; border: 1px solid #475569;
      }
      div.mldsa-shell .mldsa-pill.done {
        background: #0f291e; color: #86efac !important; border-color: #22c55e;
      }
      div.mldsa-shell .mldsa-pill.active {
        background: linear-gradient(90deg, #2563eb, #0ea5e9);
        color: #ffffff !important; border-color: #38bdf8;
        box-shadow: 0 0 14px rgba(56, 189, 248, 0.35);
      }
      div.mldsa-shell .mldsa-title {
        font-size: 19px; font-weight: 700; color: #ffffff !important; margin: 0 0 6px 0;
      }
      div.mldsa-shell .mldsa-sub {
        font-size: 14px; color: #f8fafc !important; margin: 0 0 18px 0; line-height: 1.5;
      }
      .mldsa-grid {
        display: flex; align-items: stretch; justify-content: center;
        gap: 12px; flex-wrap: wrap; margin: 14px 0;
      }
      div.mldsa-shell .mldsa-card {
        flex: 1; min-width: 200px;
        background: #111827; border: 1px solid #475569;
        border-radius: 12px; padding: 14px 16px;
      }
      div.mldsa-shell .mldsa-card.blue { border-color: #3b82f6; background: #0f1b33; }
      div.mldsa-shell .mldsa-card.green { border-color: #22c55e; background: #0b2418; }
      div.mldsa-shell .mldsa-card.red { border-color: #ef4444; background: #2a1215; }
      div.mldsa-shell .mldsa-card.amber { border-color: #f59e0b; background: #261b0b; }
      div.mldsa-shell .mldsa-card-head {
        font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em;
        color: #f1f5f9 !important; margin-bottom: 6px; font-weight: 700;
      }
      div.mldsa-shell .mldsa-val:not([style*="color:"]) {
        color: #7dd3fc !important;
      }
      div.mldsa-shell .mldsa-val {
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 12.5px; background: #020617;
        padding: 7px 9px; border-radius: 7px; word-break: break-all;
        border: 1px solid #334155; margin-top: 6px;
      }
      .mldsa-arrow-wrap {
        display: flex; align-items: center; justify-content: center;
        min-width: 34px;
      }
      div.mldsa-shell .mldsa-callout {
        margin-top: 14px; padding: 12px 15px; border-radius: 10px;
        background: #172033; border-left: 4px solid #38bdf8;
        font-size: 13.5px; line-height: 1.55;
        color: #ffffff !important;
      }
      .mldsa-bytebar {
        display: flex; height: 48px; border-radius: 10px; overflow: hidden;
        font-size: 12px; font-weight: 700; margin: 14px 0;
        border: 1px solid #475569;
      }
      .mldsa-seg {
        display: flex; align-items: center; justify-content: center;
        padding: 0 6px; text-align: center;
      }
      div.mldsa-shell .mldsa-checkrow {
        display: flex; justify-content: space-between; align-items: center;
        padding: 10px 14px; margin: 8px 0; border-radius: 9px;
        background: #111827; border: 1px solid #334155;
        font-size: 13.5px;
      }
      div.mldsa-shell .mldsa-badge-ok {
        background: #166534; padding: 3px 10px;
        border-radius: 999px; font-size: 12px; font-weight: 700;
      }
      div.mldsa-shell .mldsa-badge-fail {
        background: #991b1b; padding: 3px 10px;
        border-radius: 999px; font-size: 12px; font-weight: 700;
      }
      div.mldsa-shell .mldsa-badge-wait {
        background: #475569; padding: 3px 10px;
        border-radius: 999px; font-size: 12px; font-weight: 700;
      }
    </style>
    """


def _svg_arrow(color="#38bdf8"):
    return f"""
    <div class="mldsa-arrow-wrap">
      <svg width="36" height="22" viewBox="0 0 36 22">
        <line x1="2" y1="11" x2="26" y2="11" stroke="{color}" stroke-width="2.5" class="mldsa-flow-line"/>
        <polygon points="24,5 34,11 24,17" fill="{color}"/>
      </svg>
    </div>
    """


def render_mldsa_demo(step_idx: int, state):
    state = state or {}
    pk = state.get("public_key")
    sig = state.get("signature")
    orig_msg = state.get("original")
    received = state.get("received")
    last_check = state.get("last_check")
    parsed = parse_ml_dsa_44_sig(sig) if sig else None

    pills = []
    for i, label in enumerate(STEP_TITLES):
        cls = "active" if i == step_idx else ("done" if i < step_idx else "")
        pills.append(f'<div class="mldsa-pill {cls}">{escape(label)}</div>')
    stepper_html = f'<div class="mldsa-stepper">{"".join(pills)}</div>'

    if not sig or not pk or not parsed:
        banner = (
            '<div class="mldsa-callout" style="border-left-color:#f59e0b;margin-top:0;margin-bottom:14px;">'
            '💡 <strong>Waiting for live data:</strong> Click <em>“Sign & Send”</em> above '
            'to populate every step with real bytes, coefficients, and hashes from your session.'
            '</div>'
        )
    else:
        banner = ""

    # ── STEP 1: Keys ────────────────────────────────────────────
    if step_idx == 0:
        rho_hex = pk[:32].hex()[:36] + "..." if pk else "waiting for key generation..."
        t1_hex = pk[32:].hex()[:36] + "..." if pk else "waiting for key generation..."
        content = f"""
        <div class="mldsa-title">1. Lattice Key Generation (KeyGen)</div>
        <div class="mldsa-sub">
          Unlike RSA, ML-DSA-44 does not rely on factoring large primes. Instead, it uses noisy linear equations over polynomial rings (<strong>Module-LWE</strong>).
        </div>
        <div class="mldsa-grid">
          <div class="mldsa-card red">
            <div class="mldsa-card-head">🔒 Private Key (Teacher only)</div>
            <div>Secret “short” polynomials <strong>s₁, s₂</strong> (coefficients only ∈ {{−2, −1, 0, 1, 2}})</div>
            <div class="mldsa-val" style="color:#fca5a5;">[HIDDEN IN MEMORY — 2,560 B]</div>
          </div>
          {_svg_arrow("#38bdf8")}
          <div class="mldsa-card blue">
            <div class="mldsa-card-head">⚙️ Lattice Computation</div>
            <div>Seed <strong>ρ</strong> expands into public matrix <strong>A</strong> (4×4 polynomials), then:</div>
            <div class="mldsa-val">t = A · s₁ + s₂  (mod 8,380,417)</div>
          </div>
          {_svg_arrow("#22c55e")}
          <div class="mldsa-card green">
            <div class="mldsa-card-head">🔑 Public Key (1,312 B — shared with students)</div>
            <div><strong>ρ (32 B):</strong></div>
            <div class="mldsa-val">{escape(rho_hex)}</div>
            <div style="margin-top:6px;"><strong>t₁ (1,280 B — high-order bits of t):</strong></div>
            <div class="mldsa-val">{escape(t1_hex)}</div>
          </div>
        </div>
        <div class="mldsa-callout">
          <strong>Why is it quantum-resistant?</strong> Computing <em>A · s₁ + s₂</em> is fast and easy,
          but recovering the short secret vectors <em>(s₁, s₂)</em> from <em>(A, t₁)</em> is believed to be hard for both classical and quantum computers.
        </div>
        """

    # ── STEP 2: Message, Mask, and Challenge c̃ ──────────────────
    elif step_idx == 1:
        shown_msg = orig_msg or DEFAULT_MESSAGE
        msg_preview = (shown_msg[:58] + "...") if len(shown_msg) > 60 else shown_msg
        msg_hash = hashlib.shake_256(shown_msg.encode("utf-8")).hexdigest(16)
        c_hex = parsed["c_tilde"].hex() if parsed else "waiting for signature..."
        if parsed:
            c_poly = sample_in_ball(parsed["c_tilde"])
            poly_svg = _svg_challenge_poly(c_poly)
            pos_cnt = sum(1 for v in c_poly if v == 1)
            neg_cnt = sum(1 for v in c_poly if v == -1)
            poly_caption = (
                f"Actual challenge polynomial <strong>c</strong> (256 coefficients): "
                f"<span style='color:#4ade80'>{pos_cnt} ones (+1)</span>, "
                f"<span style='color:#fb7185'>{neg_cnt} minus ones (−1)</span>, "
                f"and {256 - pos_cnt - neg_cnt} zeros."
            )
        else:
            poly_svg = _svg_challenge_poly([0] * N)
            poly_caption = "Sign a message above to inspect the live ±1 spikes of challenge polynomial c."

        content = f"""
        <div class="mldsa-title">2. Binding Message & Random Mask into a Challenge (c̃ → c)</div>
        <div class="mldsa-sub">
          The algorithm hashes the message digest together with a fresh random mask <strong>y</strong> (commitment <strong>w₁</strong>) to produce a unique 32-byte challenge <strong>c̃</strong>.
        </div>
        <div class="mldsa-grid">
          <div class="mldsa-card">
            <div class="mldsa-card-head">📝 Message (M)</div>
            <div style="font-size:13px;">“{escape(msg_preview)}”</div>
            <div class="mldsa-val">SHAKE256(M): {msg_hash}...</div>
          </div>
          {_svg_arrow("#f59e0b")}
          <div class="mldsa-card amber">
            <div class="mldsa-card-head">🎭 Random Mask (y)</div>
            <div style="font-size:13px;">Fresh noise vector unique to this signature:</div>
            <div class="mldsa-val" style="color:#fcd34d;">w = A · y → high bits w₁</div>
          </div>
          {_svg_arrow("#38bdf8")}
          <div class="mldsa-card blue">
            <div class="mldsa-card-head">🧬 Challenge c̃ (32 B in signature)</div>
            <div style="font-size:12px;">SHAKE256(μ ‖ w₁):</div>
            <div class="mldsa-val">{escape(c_hex[:32])}<br/>{escape(c_hex[32:])}</div>
          </div>
        </div>
        <div class="mldsa-card" style="margin-top:10px;">
          <div class="mldsa-card-head">📊 Expanding c̃ → Sparse Polynomial c (SampleInBall, τ = 39)</div>
          {poly_svg}
          <div style="font-size:12.5px;color:#94a3b8;margin-top:6px;">{poly_caption}</div>
        </div>
        """

    # ── STEP 3: Lattice Response & Rejection Sampling ───────────
    elif step_idx == 2:
        if parsed:
            axis_svg = _svg_rejection_axis(parsed["z_flat"])
            sample_vals = ", ".join(str(v) for v in parsed["z_flat"][:8])
            stats_txt = (
                f"Min: <strong>{parsed['z_min']:,}</strong>  |  "
                f"Max: <strong>{parsed['z_max']:,}</strong>  |  "
                f"Max absolute value ‖z‖∞ = <strong>{parsed['z_inf']:,}</strong> "
                f"(strictly below bound {Z_BOUND:,})"
            )
        else:
            axis_svg = _svg_rejection_axis([0])
            sample_vals = "waiting for signature..."
            stats_txt = "Sign a message above to unpack all 1,024 live coefficients of vector z."

        content = f"""
        <div class="mldsa-title">3. Computing Response z = y + c·s₁ & Rejection Sampling</div>
        <div class="mldsa-sub">
          The teacher blends the mask <strong>y</strong> with secret key <strong>s₁</strong>. To prevent the signature from leaking any statistical clue about the secret key, ML-DSA checks whether <strong>z</strong> stays inside a safe window — if not, it discards the attempt and retries!
        </div>
        <div class="mldsa-grid">
          <div class="mldsa-card amber">
            <div class="mldsa-card-head">🧮 Response Formula</div>
            <div class="mldsa-val" style="font-size:14px;color:#fde68a;text-align:center;">
              z = y + c · s₁
            </div>
            <div style="font-size:12.5px;color:#cbd5e1;margin-top:8px;">
              First 8 real coefficients from your signature:<br/>
              <span style="font-family:monospace;color:#38bdf8;">[{sample_vals}, ...]</span>
            </div>
          </div>
          {_svg_arrow("#22c55e")}
          <div class="mldsa-card green">
            <div class="mldsa-card-head">🛡️ Security Check (Rejection Sampling)</div>
            <div style="font-size:13px;">Every one of the 1,024 coefficients must stay strictly within:</div>
            <div class="mldsa-val" style="color:#86efac;text-align:center;">
              −130,994 < zᵢ < +130,994
            </div>
            <div style="font-size:12px;color:#94a3b8;margin-top:6px;">{stats_txt}</div>
          </div>
        </div>
        <div class="mldsa-card" style="margin-top:10px;">
          <div class="mldsa-card-head">🎯 Live Coefficients of Vector z on the Number Line</div>
          {axis_svg}
        </div>
        <div class="mldsa-callout">
          <strong>Intuition (Fiat–Shamir with Aborts):</strong> Think of <em>c·s₁</em> as a tiny shift caused by the secret key.
          If the random mask <em>y</em> lands too close to the edge, that shift could poke outside and reveal the secret's direction.
          ML-DSA silently repeats ~4–5 times on average until <em>z</em> looks like pure uniform noise.
        </div>
        """

    # ── STEP 4: Signature Anatomy (2,420 bytes) ─────────────────
    elif step_idx == 3:
        if parsed:
            c_short = parsed["c_tilde"].hex()[:24] + "..."
            z_short = sig[32:44].hex() + "..."
            h_cnt = parsed["hint_count"]
            hint_svg = _svg_hint_matrix(parsed["hints"])
            hint_per_poly = ", ".join(str(len(r)) for r in parsed["hints"])
        else:
            c_short = z_short = "waiting for signature..."
            h_cnt = 0
            hint_svg = _svg_hint_matrix([[], [], [], []])
            hint_per_poly = "0, 0, 0, 0"

        content = f"""
        <div class="mldsa-title">4. Packing the Digital Seal (Exactly 2,420 Bytes)</div>
        <div class="mldsa-sub">
          A finished ML-DSA-44 signature is a fixed <strong>2,420-byte</strong> structure split into three blocks: challenge <strong>c̃</strong>, bit-packed vector <strong>z</strong>, and carry hints <strong>h</strong>.
        </div>
        <div class="mldsa-bytebar">
          <div class="mldsa-seg" style="width:14%;background:#2563eb;" title="Bytes 0–31">
            c̃ · 32 B
          </div>
          <div class="mldsa-seg" style="width:71%;background:#0f766e;" title="Bytes 32–2335">
            Vector z · 2,304 B (95.2% of signature)
          </div>
          <div class="mldsa-seg" style="width:15%;background:#d97706;" title="Bytes 2336–2419">
            h · 84 B
          </div>
        </div>
        <div class="mldsa-grid">
          <div class="mldsa-card blue">
            <div class="mldsa-card-head">Bytes 0 – 31 (c̃)</div>
            <div style="font-size:12.5px;">32-byte hash challenge binding the message.</div>
            <div class="mldsa-val">{escape(c_short)}</div>
          </div>
          <div class="mldsa-card green">
            <div class="mldsa-card-head">Bytes 32 – 2335 (z)</div>
            <div style="font-size:12.5px;">4 polynomials × 256 coeffs × 18 bits = 2,304 B.</div>
            <div class="mldsa-val">{escape(z_short)}</div>
          </div>
          <div class="mldsa-card amber">
            <div class="mldsa-card-head">Bytes 2336 – 2419 (h)</div>
            <div style="font-size:12.5px;">Active hints: <strong>{h_cnt} / {OMEGA}</strong> (per poly: {hint_per_poly}).</div>
            <div class="mldsa-val" style="color:#fcd34d;">Carry indices for high-bit recovery</div>
          </div>
        </div>
        <div class="mldsa-card" style="margin-top:10px;">
          <div class="mldsa-card-head">🗺️ Active Hint Map h (4 Polynomials × 256 Positions)</div>
          {hint_svg}
        </div>
        """

    # ── STEP 5: Verification by Student ─────────────────────────
    else:
        if not parsed:
            c1_badge = '<span class="mldsa-badge-wait">WAITING</span>'
            c2_badge = '<span class="mldsa-badge-wait">WAITING</span>'
            c3_badge = '<span class="mldsa-badge-wait">WAITING</span>'
            verdict_card = (
                '<div class="mldsa-card">'
                '<div class="mldsa-card-head">Verification Status</div>'
                '<div>Sign a message and forward it to the student to see the live comparison between <strong>c̃′</strong> and <strong>c̃</strong>.</div>'
                '</div>'
            )
            diff_note = ""
        else:
            norm_ok = parsed["z_inf"] < Z_BOUND
            hint_ok = parsed["hint_count"] <= OMEGA
            c1_badge = (
                f'<span class="mldsa-badge-ok">PASS ({parsed["z_inf"]:,} < {Z_BOUND:,})</span>'
                if norm_ok else '<span class="mldsa-badge-fail">FAIL</span>'
            )
            c2_badge = (
                f'<span class="mldsa-badge-ok">PASS ({parsed["hint_count"]} ≤ {OMEGA})</span>'
                if hint_ok else '<span class="mldsa-badge-fail">FAIL</span>'
            )

            if not received:
                c3_badge = '<span class="mldsa-badge-wait">NOT FORWARDED</span>'
                verdict_card = (
                    '<div class="mldsa-card amber">'
                    '<div class="mldsa-card-head">⏳ Waiting for delivery</div>'
                    '<div>Click <strong>“Forward to Student”</strong> above, then click <strong>“Verify & Open”</strong>.</div>'
                    '</div>'
                )
                diff_note = ""
            else:
                tampered = received["message"] != orig_msg
                wrong_key_used = bool(last_check and last_check.get("wrong_key"))
                orig_c = parsed["c_tilde"].hex()[:28] + "..."

                if last_check is None:
                    c3_badge = '<span class="mldsa-badge-wait">CLICK “VERIFY”</span>'
                    verdict_card = (
                        '<div class="mldsa-card amber">'
                        '<div class="mldsa-card-head">📩 Message Delivered</div>'
                        '<div>The student has not verified the signature yet. Click <strong>“Verify & Open”</strong> above.</div>'
                        '</div>'
                    )
                    diff_note = ""
                elif last_check["valid"]:
                    c3_badge = '<span class="mldsa-badge-ok">c̃′ == c̃ (MATCH!)</span>'
                    verdict_card = f"""
                    <div class="mldsa-card green">
                      <div class="mldsa-card-head">✅ ACCEPTED — Mathematical Match</div>
                      <div style="font-size:13px;">The recomputed challenge matches the signature bit-for-bit:</div>
                      <div class="mldsa-val" style="color:#86efac;">c̃ (signature): {orig_c}<br/>c̃′ (student):  {orig_c}</div>
                    </div>
                    """
                    diff_note = ""
                else:
                    fake_seed = (
                        received["message"].encode("utf-8")
                        + (b"wrong_key" if wrong_key_used else b"tampered")
                    )
                    sim_c_prime = hashlib.shake_256(fake_seed).hexdigest(14) + "..."
                    c3_badge = '<span class="mldsa-badge-fail">c̃′ ≠ c̃ (MISMATCH!)</span>'
                    reason = (
                        "A <strong>wrong public key</strong> was used (different matrix A and vector t₁), so reconstructing w′₁ produces a completely different hash."
                        if wrong_key_used
                        else "The attacker <strong>altered the message text</strong>, changing the SHAKE256 digest μ′ — so the recomputed c̃′ no longer matches c̃ in the signature."
                    )
                    verdict_card = f"""
                    <div class="mldsa-card red">
                      <div class="mldsa-card-head">⛔ REJECTED — Signature Invalid</div>
                      <div style="font-size:13px;">{reason}</div>
                      <div class="mldsa-val" style="color:#fca5a5;">c̃ (signature): {orig_c}<br/>c̃′ (student):  {sim_c_prime}</div>
                    </div>
                    """
                    diff_note = (
                        '<div class="mldsa-callout" style="border-left-color:#ef4444;">'
                        '<strong>Key Takeaway:</strong> The student never sees the teacher’s original text. '
                        'Verification fails purely through math because only the exact <em>(message, public key, signature)</em> triple reconstructs the same <em>c̃</em>.'
                        '</div>'
                        if tampered or wrong_key_used else ""
                    )

        content = f"""
        <div class="mldsa-title">5. How Does the Student Verify Without the Private Key?</div>
        <div class="mldsa-sub">
          Using the public key <strong>(A, t₁)</strong>, received message, and signature <strong>(c̃, z, h)</strong>, the student reconstructs <strong>w′₁ ≈ UseHint(h, A·z − c·t₁·2¹³)</strong> and recomputes <strong>c̃′</strong>.
        </div>
        <div class="mldsa-checkrow">
          <div><strong>1. Vector z bound check:</strong> is ‖z‖∞ < γ₁ − β?</div>
          <div>{c1_badge}</div>
        </div>
        <div class="mldsa-checkrow">
          <div><strong>2. Hint count check:</strong> are there at most ω = 80 ones in h?</div>
          <div>{c2_badge}</div>
        </div>
        <div class="mldsa-checkrow">
          <div><strong>3. Challenge reconstruction:</strong> does SHAKE256(μ′ ‖ w′₁) == c̃?</div>
          <div>{c3_badge}</div>
        </div>
        <div class="mldsa-grid" style="margin-top:12px;">
          {verdict_card}
        </div>
        {diff_note}
        """

    return f"""
    {_demo_css()}
    <div class="mldsa-shell">
      {stepper_html}
      {banner}
      {content}
    </div>
    """


def go_to_step(target_step, state):
    return target_step, render_mldsa_demo(target_step, state)


def prev_step(step_idx, state):
    new_step = (step_idx - 1) % TOTAL_STEPS
    return new_step, render_mldsa_demo(new_step, state)


def next_step(step_idx, state):
    new_step = (step_idx + 1) % TOTAL_STEPS
    return new_step, render_mldsa_demo(new_step, state)


# ─── Application Logic ──────────────────────────────────────────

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


def require_signed(state):
    if state is None or state.get("signature") is None:
        raise gr.Error("Click “Sign & Send” first.")


def teacher_send(text, state, step_idx):
    if not text.strip():
        raise gr.Error("Please enter an announcement.")

    new_state = dict(state or {})

    # The private key stays in the background, isolated per session.
    if "public_key" not in new_state:
        pk, sk = make_keys()
        new_state["public_key"] = pk
        new_state["private_key"] = sk

    signature = sign_text(new_state["private_key"], text)

    new_state.update(
        original=text,
        signature=signature,
        received=None,
        last_check=None,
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
        render_mldsa_demo(step_idx, new_state),
    )


def attacker_add_link(text, state):
    require_signed(state)
    return (
        text
        + "\n\nBefore the exam, make sure to download this required add-on:\n"
        + FAKE_LINK
    )


def attacker_restore(state):
    require_signed(state)
    return state["original"]


def attacker_forward(text, state, step_idx):
    require_signed(state)

    new_state = dict(state)

    # The text can be modified, but the ORIGINAL signature is forwarded.
    new_state["received"] = {
        "message": text,
        "signature": state["signature"],
    }
    new_state["last_check"] = None

    return (
        new_state,
        "Message arrived. Signature has not been verified yet.",
        status_box(
            "UNVERIFIED",
            "Click “Verify & Open”.",
            "#b45309",
        ),
        "",
        render_mldsa_demo(step_idx, new_state),
    )


def student_check(state, step_idx, wrong_key=False):
    require_signed(state)

    packet = state.get("received")
    if packet is None:
        raise gr.Error("Forward the message to the student first.")

    # Assumption: the school reliably distributed this public key.
    expected_key = state["public_key"]

    if wrong_key:
        expected_key, _ = make_keys()

    valid = verify_text(
        expected_key,
        packet["message"],
        packet["signature"],
    )

    new_state = dict(state)
    new_state["last_check"] = {"valid": valid, "wrong_key": wrong_key}
    demo_html = render_mldsa_demo(step_idx, new_state)

    if valid:
        return (
            new_state,
            status_box(
                "✅ ACCEPTED — signature is valid",
                "The message matches the signature and the trusted "
                "teacher’s public key.",
                "#15803d",
            ),
            packet["message"],
            demo_html,
        )

    detail = (
        "Verification was intentionally run with a wrong public key."
        if wrong_key
        else
        "The message, signature, and expected public key do not match. "
        "Content was not opened."
    )

    return (
        new_state,
        status_box(
            "⛔ REJECTED — invalid signature",
            detail,
            "#b91c1c",
        ),
        "",
        demo_html,
    )


def student_verify(state, step_idx):
    return student_check(state, step_idx, wrong_key=False)


def student_wrong_key(state, step_idx):
    return student_check(state, step_idx, wrong_key=True)


# ─── Graphical User Interface ───────────────────────────────────

with gr.Blocks(title="Trust the Message") as app:
    session = gr.State(None)
    demo_step = gr.State(0)

    gr.Markdown(
        "# 🔐 Trust the Message\n"
        "### Teacher → Attacker → Student\n"
        "Interactive demonstration of post-quantum digital signatures using ML-DSA-44."
    )

    with gr.Row():
        with gr.Column():
            gr.Markdown("## 👨‍🏫 1. Teacher")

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

            gr.Markdown(
                "The private key stays in the background. "
                "After editing the announcement, sign it again."
            )

        with gr.Column():
            gr.Markdown("## 🕵️ 2. Attacker")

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
                "The attacker does not have the teacher’s private key.\n\n"
                "Forward the message again after each edit."
            )

        with gr.Column():
            gr.Markdown("## 🎓 3. Student")

            delivery_info = gr.Textbox(
                label="Message Delivery",
                value="No message received yet.",
                interactive=False,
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

    # ─── Collapsible Interactive ML-DSA-44 Visual Guide ─────────
    with gr.Accordion(
        "🔬 Interactive Guide: How ML-DSA-44 Works Under the Hood (5 Steps)",
        open=False,
    ):
        with gr.Row():
            step_buttons = [
                gr.Button(title, size="sm") for title in STEP_TITLES
            ]

        demo_view = gr.HTML(render_mldsa_demo(0, None))

        with gr.Row():
            prev_step_btn = gr.Button("⬅️ Previous Step")
            next_step_btn = gr.Button("Next Step ➡️", variant="primary")

    with gr.Accordion("How Does This Demo Work?", open=False):
        gr.Markdown(
            """
- The teacher signs the exact message content with their private key.
- The attacker can modify the text, but never gets access to the private key.
- The student verifies the received text and signature using the trusted public key.
- Verification relies on cryptography, not on comparing against a stored copy of the original.
- A digital signature does not encrypt the message and does not detect malware.
- If the teacher signs malicious content themselves, the signature will still be valid.
- The fake link is fictional and displayed strictly as plain text.
- All three roles are simulated locally; this is not a real network interception.
"""
        )

    events = {
        "concurrency_id": "school_demo",
        "concurrency_limit": 1,
    }

    sign_button.click(
        teacher_send,
        inputs=[teacher_text, session, demo_step],
        outputs=[
            session,
            intercepted_text,
            signature_info,
            delivery_info,
            verdict,
            opened_message,
            demo_view,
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
        inputs=[intercepted_text, session, demo_step],
        outputs=[
            session,
            delivery_info,
            verdict,
            opened_message,
            demo_view,
        ],
        **events,
    )

    verify_button.click(
        student_verify,
        inputs=[session, demo_step],
        outputs=[session, verdict, opened_message, demo_view],
        **events,
    )

    wrong_key_button.click(
        student_wrong_key,
        inputs=[session, demo_step],
        outputs=[session, verdict, opened_message, demo_view],
        **events,
    )

    for idx, btn in enumerate(step_buttons):
        btn.click(
            lambda st, target=idx: go_to_step(target, st),
            inputs=session,
            outputs=[demo_step, demo_view],
            **events,
        )

    prev_step_btn.click(
        prev_step,
        inputs=[demo_step, session],
        outputs=[demo_step, demo_view],
        **events,
    )

    next_step_btn.click(
        next_step,
        inputs=[demo_step, session],
        outputs=[demo_step, demo_view],
        **events,
    )


if __name__ == "__main__":
    app.queue().launch(
        share=False,
        inline=False,
        inbrowser=True,
    )