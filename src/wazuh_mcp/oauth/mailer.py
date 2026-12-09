"""Delivery of sign-in links."""

from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import Literal, Protocol

log = logging.getLogger(__name__)


class Mailer(Protocol):
    async def send_login_link(self, to: str, link: str, *, client_name: str, ttl_minutes: int) -> None: ...


def compose(sender: str, to: str, link: str, *, client_name: str, ttl_minutes: int) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = "Your Wazuh MCP sign-in link"
    msg.set_content(
        f"Someone (hopefully you) asked to connect {client_name} to the Wazuh MCP server.\n\n"
        f"Open this link in the same browser to continue:\n\n{link}\n\n"
        f"It works once and expires in {ttl_minutes} minutes. "
        "If you did not ask for this, ignore this email.\n"
    )
    return msg


class SMTPMailer:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        sender: str,
        username: str | None = None,
        password: str | None = None,
        security: Literal["starttls", "ssl", "none"] = "starttls",
        timeout: float = 15.0,
    ):
        self.host, self.port, self.sender = host, port, sender
        self.username, self.password = username, password
        self.security, self.timeout = security, timeout

    async def send_login_link(self, to: str, link: str, *, client_name: str, ttl_minutes: int) -> None:
        msg = compose(self.sender, to, link, client_name=client_name, ttl_minutes=ttl_minutes)
        await asyncio.to_thread(self._send, msg)
        log.info("Sent a sign-in link to %s", to)

    def _send(self, msg: EmailMessage) -> None:
        context = ssl.create_default_context()
        if self.security == "ssl":
            smtp: smtplib.SMTP = smtplib.SMTP_SSL(
                self.host, self.port, timeout=self.timeout, context=context
            )
        else:
            smtp = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
        with smtp:
            if self.security == "starttls":
                smtp.starttls(context=context)
            if self.username:
                smtp.login(self.username, self.password or "")
            smtp.send_message(msg)


class LogMailer:
    """Writes the link to the log instead of sending it. Development only:
    anyone who can read the log can sign in as anyone."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []

    async def send_login_link(self, to: str, link: str, *, client_name: str, ttl_minutes: int) -> None:
        self.sent.append((to, link))
        log.warning("[magic-link] %s %s", to, link)
