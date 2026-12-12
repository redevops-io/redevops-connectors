"""A stateful fake of Intuit's token endpoint + the QuickBooks Online API as a Transport. SYNTHETIC: written from the
public documentation; it enforces the documented rules the adapter must honour (refresh-token ROTATION, Basic client
auth, requestid replay, DocNumber uniqueness, pinned minorversion) and proves nothing about live behaviour."""
from __future__ import annotations

import base64
import copy
import json
import re
import urllib.parse
from decimal import Decimal
from pathlib import Path

from redevops_connectors import Response
from redevops_connectors.providers import quickbooks_core as qc
from redevops_connectors.transport import TransportTimeout

FIX = Path(__file__).resolve().parent.parent / "fixtures"


def load(provider: str, name: str):
    return json.loads((FIX / provider / name).read_text(), parse_float=Decimal)


def _resp(status: int, obj) -> Response:
    text = qc.dumps_exact(obj).decode() if obj is not None else ""
    return Response(status=status, text=text, json=json.loads(text) if text else None)


class FakeQuickBooks:
    def __init__(self, *, realm="9130350000000001", environment="sandbox", client_id="FIXTURE-CLIENT-ID",
                 client_secret="FIXTURE-CLIENT-SECRET", refresh_token="FIXTURE-REFRESH-TOKEN-0"):
        self.realm, self.env, self.client_id, self.client_secret = realm, environment, client_id, client_secret
        self.valid_refresh, self.valid_access, self.refresh_count = refresh_token, set(), 0
        self.entities, self._id, self.requests, self.calls, self.posts = {}, 100, {}, [], []
        self.drop_writes, self.timeout_after_commit, self.script = False, 0, []

    # Transport protocol
    def request(self, method, url, *, headers=None, body=None, timeout=30.0) -> Response:
        headers = dict(headers or {})
        self.calls.append({"method": method.upper(), "url": url, "headers": headers, "body": body})
        if url == qc.TOKEN_URL:
            return self._token(headers, body or b"")
        if self.script:
            st = self.script.pop(0)
            if st != 200:
                return _resp(st, {"Fault": {"Error": [{"Message": "scripted", "code": "0"}], "type": "SERVICE"}})
        assert url.startswith(f"{qc.API_HOSTS[self.env]}/v3/company/{self.realm}/"), url
        sp = urllib.parse.urlsplit(url)
        q = dict(urllib.parse.parse_qsl(sp.query))
        assert q.get("minorversion") == str(qc.MINOR_VERSION)
        auth = headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or auth[7:] not in self.valid_access:
            return _resp(401, {"Fault": {"Error": [{"Message": "message=AuthenticationFailed", "code": "3200"}], "type": "AUTHENTICATION"}})
        res = sp.path.rsplit("/", 1)[1]
        if method.upper() == "GET" and res == "query":
            return _resp(200, self._query(q["query"]))
        if method.upper() == "POST" and res == "journalentry":
            return self._post_je(q.get("requestid", ""), body or b"")
        return _resp(404, {})

    def _token(self, headers, body) -> Response:
        want = "Basic " + base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
        if headers.get("Authorization") != want:
            return _resp(401, {"error": "invalid_client"})
        form = dict(urllib.parse.parse_qsl(body.decode()))
        if "client_secret" in form or "client_id" in form:
            return _resp(400, {"error": "invalid_request"})            # credentials belong in the Basic header only
        if form.get("grant_type") == "authorization_code":
            if form.get("code") != "CODE-1":
                return _resp(400, {"error": "invalid_grant"})
        elif form.get("grant_type") != "refresh_token" or form.get("refresh_token") != self.valid_refresh:
            return _resp(400, {"error": "invalid_grant"})
        self.refresh_count += 1
        self.valid_refresh = f"FIXTURE-REFRESH-TOKEN-{self.refresh_count}"
        access = f"FIXTURE-ACCESS-TOKEN-{self.refresh_count}"
        self.valid_access.add(access)
        return _resp(200, {"token_type": "bearer", "access_token": access, "refresh_token": self.valid_refresh,
                           "expires_in": 3600, "x_refresh_token_expires_in": 8640000})

    def _query(self, text):
        m = re.fullmatch(r"select \* from (\w+)(?: where (.+?))? startposition (\d+) maxresults (\d+)", text)
        assert m, text
        entity, where, start, maxr = m.group(1), m.group(2), int(m.group(3)), int(m.group(4))
        rows = list(self.entities.get(entity, {}).values())
        for cond in (where.split(" and ") if where else []):
            cm = re.fullmatch(r"(\w+) = '((?:[^'\\]|\\.)*)'", cond)
            assert cm, cond
            val = cm.group(2).replace("\\'", "'").replace("\\\\", "\\")
            rows = [r for r in rows if str(r.get(cm.group(1))) == val]
        page = rows[start - 1:start - 1 + maxr]
        return {"QueryResponse": ({entity: copy.deepcopy(page), "startPosition": start, "maxResults": len(page)} if page else {})}

    def _post_je(self, requestid, body) -> Response:
        if requestid in self.requests:
            return self.requests[requestid]
        entry = json.loads(body.decode(), parse_float=Decimal)
        self.posts.append(entry)
        je = self.entities.setdefault("JournalEntry", {})
        if any(r.get("DocNumber") == entry.get("DocNumber") for r in je.values()):
            return _resp(400, {"Fault": {"Error": [{"Message": "Duplicate Document Number Error", "code": "6140"}], "type": "ValidationFault"}})
        deb = sum(l["Amount"] for l in entry["Line"] if l["JournalEntryLineDetail"]["PostingType"] == "Debit")
        cre = sum(l["Amount"] for l in entry["Line"] if l["JournalEntryLineDetail"]["PostingType"] == "Credit")
        if deb != cre:
            return _resp(400, {"Fault": {"Error": [{"Message": "not balanced", "code": "6000"}], "type": "ValidationFault"}})
        self._id += 1
        stored = {**entry, "Id": str(self._id), "SyncToken": "0"}
        resp = _resp(200, {"JournalEntry": stored})
        if not self.drop_writes:
            je[stored["Id"]] = stored
            self.requests[requestid] = resp
        if self.timeout_after_commit > 0:
            self.timeout_after_commit -= 1
            raise TransportTimeout("committed then timed out")
        return resp
