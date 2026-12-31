import argparse
import json
import sys
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from jwt_audit.core import analyze_token, crack_hmac_secret, decode_jwt, forge_none_token

console = Console()

SEV_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}


def format_markdown(decoded: dict, findings: list[dict[str, str]]) -> str:
    lines = [
        "# JWT Audit Report",
        "",
        "## Header",
        "```json",
        json.dumps(decoded["header"], indent=2),
        "```",
        "",
        "## Payload",
        "```json",
        json.dumps(decoded["payload"], indent=2),
        "```",
        "",
        "## Findings",
        "| Severity | Check | Detail |",
        "| --- | --- | --- |",
    ]
    for f in findings:
        lines.append(f"| **{f['severity']}** | `{f['check']}` | {f['detail']} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="jwt-audit",
        description="CLI JSON Web Token security auditor for authorized testing.",
    )
    parser.add_argument("token", help="JWT string (with or without 'Bearer ' prefix)")
    parser.add_argument("-w", "--wordlist", help="Wordlist path to test weak HS256/HS384/HS512 secrets")
    parser.add_argument("--forge-none", action="store_true", help="Print a forged alg:none token for authorized labs")
    parser.add_argument("-o", "--output", help="Save findings report as JSON (.json) or Markdown (.md)")
    args = parser.parse_args()

    raw_token = sys.stdin.read().strip() if args.token == "-" else args.token
    if not raw_token:
        console.print("[bold red]Error:[/] No JWT provided via argument or stdin.")
        sys.exit(1)

    try:
        decoded = decode_jwt(raw_token)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(1)

    console.print(Panel(json.dumps(decoded["header"], indent=2), title="JWT Header", border_style="cyan"))
    console.print(Panel(json.dumps(decoded["payload"], indent=2), title="JWT Payload", border_style="green"))

    findings = analyze_token(decoded)

    if args.wordlist:
        try:
            secret = crack_hmac_secret(decoded, args.wordlist)
            if secret is not None:
                findings.insert(0, {
                    "severity": "CRITICAL",
                    "check": "weak-secret",
                    "detail": f"HMAC secret cracked: '{secret}'",
                })
            else:
                console.print("[dim]No matching secret found in wordlist.[/]")
        except (ValueError, FileNotFoundError) as exc:
            console.print(f"[bold red]Wordlist error:[/] {exc}")

    table = Table(title="Security Audit Findings")
    table.add_column("Severity", style="bold")
    table.add_column("Check")
    table.add_column("Detail")

    for f in findings:
        style = SEV_STYLE.get(f["severity"], "white")
        table.add_row(f"[{style}]{f['severity']}[/]", f["check"], f["detail"])

    console.print(table)

    if args.forge_none:
        forged = forge_none_token(decoded)
        console.print(Panel(forged, title="Forged alg:none Token (Authorized Labs Only)", border_style="red"))

    if args.output:
        if args.output.lower().endswith(".md"):
            content = format_markdown(decoded, findings)
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(content)
        else:
            report = {
                "header": decoded["header"],
                "payload": decoded["payload"],
                "findings": findings,
            }
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2)
        console.print(f"[green]Report saved to {args.output}[/]")


    if any(f["severity"] in ("HIGH", "CRITICAL") for f in findings):
        sys.exit(2)


if __name__ == "__main__":
    main()
