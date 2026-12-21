"""Teams: an Adaptive Card to a Teams Workflow webhook ("Post to a channel when a webhook request is received")."""
import json
import urllib.request

from . import __version__

UA = f"feedhub/{__version__}"
CARD_MAX = 25
LABEL = {"p1": "P1", "p2": "P2", "p3": "P3", "p4": "P4"}


def _fact(item, resolved):
    title = LABEL[item["priority"]] + (f" {item['host']}" if item["host"] else "")
    text = item["title"]
    if item["link"].startswith(("https://", "http://")):
        text = f"[{text}]({item['link']})"
    if item["action"] and not resolved:
        text += f"  \nTo do: {item['action']}"
    return {"title": title, "value": text}


def card(title, items, link=None, resolved=False):
    urgent = not resolved and any(i["priority"] == "p1" for i in items)
    facts = [_fact(i, resolved) for i in items[:CARD_MAX]]
    if len(items) > CARD_MAX:
        facts.append({"title": "…", "value": f"{len(items) - CARD_MAX} more in the feed"})
    body = [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": title,
             "color": "Good" if resolved else ("Attention" if urgent else "Default")},
            {"type": "FactSet", "facts": facts}]
    content = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
               "version": "1.4", "body": body}
    if link:
        content["actions"] = [{"type": "Action.OpenUrl", "title": "Open the feed", "url": link}]
    return {"type": "message",
            "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": content}]}


def post(url, payload, timeout=30):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status
