from __future__ import annotations

import json

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aiops_common.secret_envelope import open_secret, seal_secret

from center.backend.app.im.webhook import PROVIDERS
from center.backend.app.models import IMChannel
from center.backend.app.schemas import IMChannelCreate
from center.backend.app.services.audit import record_audit


class IMChannelRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def list(self) -> list[IMChannel]:
        return list(self.session.scalars(select(IMChannel).where(IMChannel.channel_type.in_(PROVIDERS)).order_by(IMChannel.channel_id)))

    def get(self, channel_id: str) -> IMChannel | None:
        channel = self.session.get(IMChannel, channel_id)
        return channel if channel and channel.channel_type in PROVIDERS else None

    def create(self, payload: IMChannelCreate) -> IMChannel:
        if payload.channel_type == "telegram":
            destination = json.dumps({
                "bot_token": payload.telegram_bot_token.get_secret_value(),
                "chat_id": payload.telegram_chat_id.get_secret_value(),
            })
        else:
            destination = payload.webhook_url.get_secret_value()
        channel = IMChannel(
            channel_id=self._next_channel_id(),
            channel_type=payload.channel_type,
            locale=payload.locale,
            webhook_url_encrypted=seal_webhook_url(destination),
            signing_secret_encrypted=seal_webhook_url(payload.signing_secret.get_secret_value()) if payload.signing_secret else None,
            enabled=payload.enabled,
        )
        self.session.add(channel)
        record_audit(
            self.session,
            "im_channel_created",
            {"channel_id": channel.channel_id, "channel_type": channel.channel_type, "enabled": channel.enabled},
        )
        self.session.commit()
        self.session.refresh(channel)
        return channel

    def _next_channel_id(self) -> str:
        count = int(self.session.scalar(select(func.count()).select_from(IMChannel)) or 0)
        return f"im_{count + 1:06d}"


def im_channel_to_dict(channel: IMChannel) -> dict[str, object]:
    return {
        "channel_id": channel.channel_id,
        "channel_type": channel.channel_type,
        "enabled": channel.enabled,
        "locale": channel.locale,
        "has_signing_secret": bool(channel.signing_secret_encrypted),
    }


def seal_webhook_url(webhook_url: str) -> str:
    return seal_secret(webhook_url)


def open_webhook_url(sealed: str) -> str:
    return open_secret(sealed)


def open_signing_secret(sealed: str | None) -> str | None:
    if not sealed:
        return None
    return open_webhook_url(sealed)
