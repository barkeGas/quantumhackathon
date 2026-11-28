"""ASGI entrypoint for Vercel (and any ASGI host).

Vercel looks for ``app`` and runs it as a single function. The Gradio
Blocks object lives in ``main.py``; here it is mounted on a FastAPI app
so it becomes a normal ASGI application.
"""
from fastapi import FastAPI

import gradio as gr

from main import app as demo

app = gr.mount_gradio_app(FastAPI(), demo, path="/")
