"""Start the pinned Hermes ACP adapter with only the planning tool enabled."""


def restrict_native_tools():
    # Hermes 0.19.0 SessionManager explicitly selects "hermes-acp" on new
    # sessions and reloads. Override that bundle in this child process only.
    from toolsets import create_custom_toolset, resolve_toolset

    create_custom_toolset("hermes-acp", "Admissions chat", tools=["todo"])
    if set(resolve_toolset("hermes-acp")) != {"todo"}:
        raise RuntimeError("Unexpected native ACP tools")


def main():
    from acp_adapter.entry import main as run_acp
    from hermes_cli.config import load_config

    profile = load_config()
    memory = profile.get("memory", {})
    if (memory.get("memory_enabled") is not False
            or memory.get("user_profile_enabled") is not False
            or memory.get("provider") or profile.get("mcp_servers")):
        raise RuntimeError("Expected the restricted MAI Hermes profile")
    restrict_native_tools()
    run_acp()


if __name__ == "__main__":
    main()
