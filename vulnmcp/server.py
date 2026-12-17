from fastmcp import FastMCP

from vulnmcp.auth import get_auth
from vulnmcp.skills import attack, cwe, gcve, severity, vulnerability_lookup

SKILLS = [severity, cwe, attack, vulnerability_lookup, gcve]

mcp = FastMCP(
    name="VulnMCP",
    instructions=" ".join(
        ["VulnMCP provides AI-driven vulnerability management tools."]
        + [skill.INSTRUCTIONS for skill in SKILLS]
    ),
    # Bearer-token check on the HTTP transports when VULNMCP_AUTH_TOKEN is set.
    auth=get_auth(),
)

for skill in SKILLS:
    skill.register(mcp)


def main() -> None:
    mcp.run()
