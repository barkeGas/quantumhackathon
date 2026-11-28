# Trust the Message — ML-DSA-44 demo

An educational demonstration of ML-DSA-44 signatures: a professor signs an
announcement, an attacker edits it, and a student verifies it.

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
