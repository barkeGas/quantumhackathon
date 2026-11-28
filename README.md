# Trust the Message — ML-DSA-44 and Shor's attack lab

An educational demonstration of ML-DSA-44 signatures: a professor signs an
announcement, an attacker edits it, and a student verifies it.
The existing local and webhook modes are preserved. All interface text is in
English. A fourth tab adds an independent, real Qiskit simulation of quantum
order finding followed by a toy RSA signature forgery.

## Install (Python 3.12)

macOS / Linux:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py
```

Windows:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

## Local

```powershell
.\.venv\Scripts\python.exe main.py
```

Hot reload (server + browser refresh on every `.py`/`.css` change):

```powershell
.\.venv\Scripts\python.exe main.py --reload
```

## Multi-machine (webhook.site)

Two webhook.site inboxes relay the messages between machines.

```powershell
# professor's machine
python main.py --remote --role professor

# attacker's machine
python main.py --remote --role attacker

# student's machine
python main.py --remote --role student

# or all three tabs on one machine
python main.py --remote
```

Defaults point at the inboxes from the sibling `Trust the Message` app. Override
them with `--attacker-inbox` / `--student-inbox`, or with the
`ATTACKER_INBOX_URL` / `STUDENT_INBOX_URL` environment variables. The student
pins the professor's public key from `keys_data.py` (demo keys only).

## Vercel

The project deploys as one ASGI function (`vercel_app.py`), configured through
`vercel.json` and `pyproject.toml`. `vercel.json` pins the FastAPI preset so the
project doesn't fall back to the legacy `/api` function mode:

```powershell
npm i -g vercel
vercel
```

Recommended project settings (Environment Variables):

| Variable | Value |
| --- | --- |
| `QFF_ROLE` | `all`, `professor`, `attacker` or `student` |
| `ATTACKER_INBOX_URL` | `https://webhook.site/<token>` |
| `STUDENT_INBOX_URL` | `https://webhook.site/<token>` |
| `GRADIO_ANALYTICS_ENABLED` | `False` |
| `QFF_REMOTE` | optional — remote is on by default on Vercel; set `0` for the in-process demo |

Deploy one project per role if you want each link to expose only one tab.
Remote mode is also enabled automatically when an inbox URL or `QFF_ROLE` is set.
The startup log line `[trust-the-message] remote=... role=... vercel=...` shows
which mode the deployment picked. After adding or changing environment
variables, redeploy — existing deployments keep the environment they were
created with.

### Deploy the Shor addition

Use the `shor-web` branch for a Vercel Preview Deployment in the existing
project. Keep the current `QFF_ROLE` and inbox environment settings. The
entrypoint stays `vercel_app:app`; no new service or API key is needed. Open
the **4. Shor's Attack Lab** tab (visible with every role selection).
Merge into the project's configured production branch only when ready to
update the production URL. Pushing a feature branch does not by itself
guarantee that `quantumhackathon.vercel.app` is updated.

The new callback is `queue=False`, named `shor_demo`, with all inputs sent in
one HTTP request. It uses no `gr.State`, webhook requests or generated image
files. Qiskit loads only on the first simulation request. Histogram and
circuit overview are inline SVG, avoiding matplotlib and temporary image
URLs that could fail on another serverless instance. Runtime dependencies
are declared in both `requirements.txt` and `pyproject.toml`.

### What to expect on Vercel

- Vercel runs the app as a serverless function. Gradio keeps its event queue and
  `gr.State` in memory, and Vercel does not guarantee that sequential requests
  reach the same instance. Under load, or after a cold start, a session can lose
  its state.
- Gradio's queue streams over SSE, so a function invocation can stay open for the
  default 300 s duration (Hobby) and is then recycled.
- **Remote mode is stateless** (the selected envelope travels in the dropdown
  value), so it is the recommended mode on Vercel.
- The in-process demo (`python main.py` without `--remote`) is best run locally or
  on a host that keeps one process alive, such as Hugging Face Spaces, Render or
  Railway.

## Shor experiment and evidence

1. Open **Shor's Attack Lab** and keep the two default English messages.
2. Click **Run Shor simulation and forge toy RSA signature**.
3. Read the measured phase, candidate period, verified factors and recovered
   RSA private exponent. The default seed is 2026 and the shot count is 1024.
4. Compare the five expected/observed rows and the measured histogram.
5. Open the register-level circuit view to explain the quantum component.

The public RSA key is `(n=33, e=3)`. The simulator constructs a 14-qubit
Qiskit circuit: 8 counting qubits, 6 work qubits initially in `|1>`, controlled
modular multiplications with base 5, and an inverse QFT. Statevector sampling
is performed only on the counting register. Continued fractions recover a
candidate period; modular exponentiation validates it. GCDs then yield the
factors, from which the attacker derives the private exponent and signs the
altered message. The teacher's known test key is used only to produce the
initial signature, not to supply the attack result.

For the default example the period is 10, the factors are 3 and 11, and the
recovered private exponent is 7. Observed results are computed on each run:

| Case | Expected |
| --- | --- |
| RSA original + original signature | ACCEPTED |
| RSA altered + original signature | REJECTED |
| RSA altered + new forged signature | ACCEPTED after successful key recovery |
| ML-DSA original + original signature | ACCEPTED |
| ML-DSA altered + original signature | REJECTED |

No useful period means **NOT ATTEMPTED** for the forgery; there is no
classical-factoring fallback or canned histogram. Equal messages and
collisions in the tiny `SHA-256(message) mod 33` representation are rejected
with an explanation before the simulation starts. A seed controls simulated
measurement sampling only; ML-DSA keys/signatures are generated normally.

### Limits and presentation wording

- This is an educational Shor simulation on a conventional computer, using
  dense controlled gates for a fixed small modulus. It is not scalable and
  does not demonstrate quantum advantage or break RSA-2048.
- The RSA signature uses tiny textbook encoding without secure padding. It
  is deliberately insecure even without a quantum computer.
- Say **"recover the toy RSA private key and forge a signature"**, not
  "decrypt an ML-DSA message". ML-DSA signs messages; it does not encrypt them.
- ML-DSA is exercised with real library calls. Rejecting an altered message
  demonstrates integrity, not a proof of post-quantum security. No attack on
  ML-DSA is implemented here.
- The pinned remote public key and its private counterpart in `keys_data.py`
  are public teaching fixtures. Role tabs are a teaching scenario, not
  authorization boundaries or a production identity system.
- Original roles and webhook delivery come from the `mm` branch; this
  addition supplies the Shor tab, English UI, tests and reproducible evidence.

## Checks

```sh
.venv/bin/python -m unittest discover -s tests -v
```

On Windows use `.\.venv\Scripts\python.exe` instead. Tests cover actual
Qiskit measurements, successful forgery, useless phases/trivial factors,
tiny-encoding collisions, malformed requests, existing ML-DSA acceptance
and rejection, and the stateless ASGI endpoint. Webhook calls are mocked;
tests do not send messages to the team's inboxes.

## Four-minute demo

- 0:00–1:00: teacher signs, attacker forwards unchanged, student accepts.
- 1:00–1:45: attacker adds the fictional link; the original signature fails.
- 1:45–3:00: run the Shor tab and show a newly forged toy RSA signature passing.
- 3:00–4:00: explain why post-quantum signatures matter, show the comparison
  table, and state the small-simulation and trusted-key limitations.

References: [IBM Shor tutorial](https://quantum.cloud.ibm.com/docs/en/tutorials/shors-algorithm)
and [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
