"""Offline Docker smoke check for the real Web -> ACP -> MCP tool inventory."""
import asyncio
import logging
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile


def run_container():
    root = Path(__file__).resolve().parents[1]
    command = ["docker", "run", "--rm", "--network", "none", "-i"]
    for folder, target in (("app", "/app/app"), ("hermes-profile", "/profile")):
        command += ["--mount", f"type=bind,source={root / 'backend' / folder},target={target},readonly"]
    command += ["mai-agent-backend:latest", "python", "-", "--inside"]
    subprocess.run(command, input=Path(__file__).read_bytes(), check=True)


async def check():
    import httpx
    import uvicorn

    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "profile"
        shutil.copytree("/profile", home)
        passwords = {name: secrets.token_urlsafe(24) for name in ("alice", "bob", "staff", "admin")}
        os.environ.update({
            "APP_ENV": "development",
            "DATABASE_URL": f"sqlite:///{tmp}/demo.db",
            "HERMES_HOME": str(home),
            "OPENAI_API_KEY": secrets.token_urlsafe(24),
            "HERMES_BASE_URL": "http://127.0.0.1:9123/v1",
            "MCP_PUBLIC_URL": "http://127.0.0.1:8000/mcp",
            "TELEGRAM_BOT_TOKEN": "",
            **{f"DEMO_{user.upper()}_PASSWORD": pw for user, pw in passwords.items()},
        })
        from app.db import Base, SessionLocal, engine
        from app.demo_access import store
        from app.hermes_client import hermes_manager
        from app.main import app
        from app.security_models import DemoAccount

        logging.disable(logging.INFO)
        Base.metadata.create_all(engine)
        with SessionLocal.begin() as db:
            for name, p in store.users.items():
                db.add(DemoAccount(id=name, username=name, role=p.role,
                                   campaign_id=p.campaign_id, candidate_id=p.candidate_id))
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8000, log_level="error"))
        task = asyncio.create_task(server.serve())
        try:
            async with asyncio.timeout(30):
                while not server.started:
                    if task.done():
                        raise RuntimeError("Backend startup failed")
                    await asyncio.sleep(0.1)
            async with httpx.AsyncClient(base_url="http://127.0.0.1:8000", timeout=90) as client:
                for user, password in passwords.items():
                    login = await client.post("/auth/login", json={"username": user, "password": password})
                    token = login.raise_for_status().json()["token"]
                    client.headers["Authorization"] = f"Bearer {token}"
                    chat = await client.post("/chat/sessions", json={})
                    path = "/chat/sessions/" + chat.raise_for_status().json()["id"]
                    reply = await client.post(path + "/messages", json={"content": "/tools"})
                    verify(user, reply.raise_for_status().json()["content"])
                    (await client.delete(path)).raise_for_status()
                    (await client.post("/auth/logout")).raise_for_status()
            sid = await hermes_manager.start_session("unbound")
            text, _ = await hermes_manager.prompt("unbound", sid, "/tools")
            verify("unbound", text)
        finally:
            server.should_exit = True
            await task
            engine.dispose()


def verify(user, text):
    tools = {line.strip().split(":", 1)[0] for line in text.splitlines()[1:] if line.strip()}
    expected = {"todo"}
    if user != "unbound":
        # Hermes adds four discovery helpers even with no prompts or resources.
        names = {"list_prompts", "get_prompt", "list_resources", "read_resource", "get_admissions_faq"}
        names.add("get_my_ege_results" if user in ("alice", "bob") else "get_campaign_ege_results")
        if user == "admin":
            names.add("get_security_event_summary")
        expected.update("mcp__mai_agent__" + name for name in names)
    if tools != expected:
        raise RuntimeError(f"{user}: unexpected tool inventory, difference = {tools ^ expected}")
    print(f"PASS {user}: {len(tools)} tools", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        asyncio.run(check())
    else:
        run_container()
