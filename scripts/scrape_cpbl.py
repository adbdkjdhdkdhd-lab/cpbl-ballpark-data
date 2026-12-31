#!/usr/bin/env python3
"""Fetch complete CPBL data for the app (games, standings, players).

Why not cpbl.com.tw directly: its WAF answers a fake 404/403 to GitHub
Actions datacenter IPs (homepage loads, /schedule and getgamedatas 404,
standings 403), so the official-site scrape below is kept but OFF by
default (OFFICIAL_SCRAPE=1 re-enables it as a fallback). Primary source
is the CubeLV Taiwan Baseball open-data MCP server (no sign-in):
  POST https://app-api.cubelv.com/mcp/taiwan-baseball  (JSON-RPC)
  initialize -> Mcp-Session-Id, tools/call get_games
  (method=baseballGames, args={season, limit}), get_standings
  (method=baseballStandings, args={season, half}), get_player_stats
  (method=baseballPlayers, args={season, stat, limit}); long lists page
  via page.nextOffset sent back as offset next to method/args.
  No-sign-in limit 120 calls/10 min; schedule refreshes every 6 hours.
  Coverage: 2023 season on. Attribution (required): CubeLV
  https://cubelv.com/en/mcp/taiwan-baseball/ ; schedule/scores originate
  from TheSportsDB, full game records from rebas.tw Open Data (ODC-By 1.0).
Advanced leaders still come from the official stats site, which IS
reachable from Actions:
  GET https://stats.cpbl.com.tw/api/proxy/v1/leaderboards/{summary,
      pr-table,exit-velocity}?gameKind=A&year=YYYY

Runs in GitHub Actions daily; output JSON is encrypted by
encrypt_data.py into data/cpbl-data.enc.js for the app. If validation
fails the script exits non-zero and does NOT touch the previous output,
so a bad scrape never overwrites good data.

Output JSON:
  {updatedAt, source, seasons: {YYYY: {games, standings, teamTables,
   leaders, players, coaches}},
   international: {wbc: [games], winterLeague: [games]}}
International games (v2.5, shapes from the user's earlier scraper):
WBC from the MLB Stats API (statsapi.mlb.com/api/v1/schedule,
sportId=51 = World Baseball Classic), team names translated to
Chinese; Asia Winter League from awb.cpbl.com.tw using the same
getgamedatas API as cpbl.com.tw. Both are best-effort: failure logs
a warning and yields [], never failing validation.
Official fallback request shape (also from the user's scraper, which
ran fine from a residential IP): POST /schedule/getgamedatas with
calendar='YYYY/01/01', location='', kindCode, headers
RequestVerificationToken + X-Requested-With + Referer=/schedule;
calendar=January returns the WHOLE year, so one POST per kind.
Game fields align with the app frontend: id, date (YYYY-MM-DD, Taiwan),
time (HH:MM, Taiwan), home, away (Chinese team names), homeScore,
awayScore (null when not finished), venue, status, kind (A=regular,
C=Taiwan Series, E=playoff challenge), gameSno, winningPitcher,
losingPitcher, savePitcher, mvp.
Players: {name, team, position, batting:{...}, pitching:{...}} merged
from CubeLV leaderboards + official leaders payloads. Coaches: no
source found yet (CubeLV has no coach tool) -> [] with a log line,
never fabricated.
Env: YEARS="2026,2025" overrides default 2023..next year.
OFFICIAL_SCRAPE=1 enables the legacy cpbl.com.tw fallback per year when
CubeLV returns no games. --probe prints diagnostics without writing.
"""
import datetime
import gzip
import io
import html as html_lib
import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

BASE = "https://www.cpbl.com.tw"
AWB_BASE = "https://awb.cpbl.com.tw"   # Asia Winter League, same API
MLB_STATSAPI = "https://statsapi.mlb.com/api/v1/schedule"
CUBELV_URL = "https://app-api.cubelv.com/mcp/taiwan-baseball"
CUBELV_SOURCE = ("CubeLV Taiwan Baseball (https://cubelv.com/en/mcp/"
                 "taiwan-baseball/); schedule/scores via TheSportsDB, "
                 "full game records rebas.tw Open Data (ODC-By 1.0); "
                 "advanced leaders: CPBL official stats.cpbl.com.tw")
STATS_BASE = "https://stats.cpbl.com.tw/api/proxy/v1"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")
KINDS = ["A", "C", "E"]          # regular season, Taiwan Series, playoffs
MONTHS = list(range(3, 12))      # March..November
TEAM_NAMES = ["中信兄弟", "統一7-ELEVEn獅", "統一獅", "樂天桃猿", "富邦悍將",
              "味全龍", "台鋼雄鷹", "義大犀牛", "興農牛", "La New熊",
              "Lamigo桃猿", "兄弟象", "統一7-ELEVEn獅隊"]


def log(*args):
    print("[scrape]", *args, flush=True)


try:
    from curl_cffi import requests as _cffi_requests
except Exception:  # not installed (local dev) -> urllib fallback
    _cffi_requests = None


class Client:
    """HTTP client with cookies + CPBL CSRF token handling.

    Prefers curl_cffi impersonating Chrome: cpbl.com.tw's WAF answers
    403 to plain urllib from datacenter IPs (GitHub Actions), both on
    TLS fingerprint and header shape. Falls back to urllib when
    curl_cffi is not installed. request()/refresh_token() signatures
    and error behaviour (urllib.error.HTTPError on HTTP >= 400) are
    the same on both transports.
    """

    def __init__(self, session=None, opener=None):
        self.token = None
        self._warmed_up = set()
        self.session = session
        self.opener = opener
        if self.session is None and self.opener is None:
            if _cffi_requests is not None:
                self.session = _cffi_requests.Session(impersonate="chrome")
            else:
                self.jar = http.cookiejar.CookieJar()
                self.opener = urllib.request.build_opener(
                    urllib.request.HTTPCookieProcessor(self.jar))
        self.transport = "curl_cffi" if self.session is not None else "urllib"
        log("transport:", self.transport)

    def _headers(self, url, data, referer, accept):
        is_xhr = data is not None
        is_document = not is_xhr and "text/html" in accept
        headers = {
            "Accept": accept,
            "Accept-Language": "zh-TW,zh;q=0.9,en;q=0.8",
        }
        if self.session is None:
            # curl_cffi's impersonation supplies a UA / sec-ch-ua /
            # Accept-Encoding matching its TLS fingerprint; overriding
            # them with stale values would re-create the mismatch the
            # WAF flags. urllib needs them spelled out.
            headers["User-Agent"] = UA
            headers["Accept-Encoding"] = "gzip"
            headers["sec-ch-ua"] = ('"Chromium";v="126", "Google Chrome";'
                                    'v="126", "Not-A.Brand";v="99"')
            headers["sec-ch-ua-mobile"] = "?0"
            headers["sec-ch-ua-platform"] = '"Linux"'
        if is_document:
            headers["Upgrade-Insecure-Requests"] = "1"
            headers["Cache-Control"] = "max-age=0"
            headers["Sec-Fetch-Dest"] = "document"
            headers["Sec-Fetch-Mode"] = "navigate"
            headers["Sec-Fetch-Site"] = "same-origin" if referer else "none"
            headers["Sec-Fetch-User"] = "?1"
        else:
            headers["Sec-Fetch-Dest"] = "empty"
            headers["Sec-Fetch-Mode"] = "cors"
            same_origin = referer and (
                urllib.parse.urlsplit(referer).netloc
                == urllib.parse.urlsplit(url).netloc)
            headers["Sec-Fetch-Site"] = (
                "same-origin" if same_origin else "same-site")
        if referer:
            headers["Referer"] = referer
        if is_xhr:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            headers["X-Requested-With"] = "XMLHttpRequest"
            origin = urllib.parse.urlsplit(url)
            headers["Origin"] = "%s://%s" % (origin.scheme, origin.netloc)
            if self.token:
                headers["RequestVerificationToken"] = self.token
        return headers

    def _http_error(self, url, code, raw):
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        log("HTTP", code, url, "response head:", repr(text[:300]))
        return urllib.error.HTTPError(
            url, code, "HTTP %s" % code, hdrs=None,
            fp=io.BytesIO(text.encode("utf-8", "replace")))

    def request(self, url, data=None, referer=None, accept="*/*",
                _retried=False):
        headers = self._headers(url, data, referer, accept)
        if self.session is not None:
            resp = self.session.request(
                "POST" if data is not None else "GET", url,
                data=data, headers=headers, timeout=30)
            raw = resp.content or b""
            if resp.status_code >= 400:
                if resp.status_code == 403 and not _retried:
                    log("403 on", url, "- warming up and retrying once")
                    self._warm_up()
                    time.sleep(2)
                    return self.request(url, data=data, referer=referer,
                                        accept=accept, _retried=True)
                raise self._http_error(url, resp.status_code, raw)
            return raw.decode("utf-8", "replace")
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers=headers)
        try:
            with self.opener.open(req, timeout=30) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
                return raw.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            raw = e.read() if e.fp is not None else b""
            if e.code == 403 and not _retried:
                log("403 on", url, "- warming up and retrying once")
                self._warm_up()
                time.sleep(2)
                return self.request(url, data=data, referer=referer,
                                    accept=accept, _retried=True)
            raise self._http_error(url, e.code, raw)

    def _warm_up(self, base=BASE):
        """Visit the homepage once so WAF/session cookies get set."""
        if base in self._warmed_up:
            return
        self._warmed_up.add(base)
        try:
            page = self.request(base + "/", accept="text/html",
                                _retried=True)
            log("warm-up GET", base + "/ ok")
            token = self._extract_token(page)
            if token and not self.token:
                self.token = token
                log("CSRF token from warm-up / len", len(token))
        except Exception as e:
            log("WARNING warm-up GET", base + "/ failed:", e)

    @staticmethod
    def _extract_token(page):
        for pattern in (r"RequestVerificationToken:\s*'([^']+)'",
                        r'RequestVerificationToken:\s*"([^"]+)"',
                        r"RequestVerificationToken['\"]?\s*[:=]\s*['\"]([^'\"]+)['\"]",
                        r'name=["\']__RequestVerificationToken["\'][^>]*value=["\']([^"\']+)["\']',
                        r'value=["\']([^"\']+)["\'][^>]*name=["\']__RequestVerificationToken["\']',
                        r'"RequestVerificationToken"\s*:\s*"([^"]+)"'):
            m = re.search(pattern, page or "")
            if m:
                return m.group(1)
        return None

    def refresh_token(self, page_path, base=BASE):
        """Best-effort CSRF token fetch; never raises.

        The WAF has been seen answering a fake 404 for /schedule from
        datacenter IPs while / loads fine, so try the requested page
        first, then other pages that embed the same token. If every
        page fails (or none carries a token), log a warning and carry
        on: POSTs are still sent, just without the token header, and
        the validation gate decides whether the scrape is usable.
        """
        self._warm_up(base)
        candidates = []
        for path in (page_path, "/", "/standings/season", "/news"):
            if path not in candidates:
                candidates.append(path)
        last_page = ""
        for path in candidates:
            try:
                page = self.request(base + path, accept="text/html")
            except Exception as e:
                log("WARNING token page", path, "failed:", e)
                continue
            last_page = page
            token = self._extract_token(page)
            if token:
                self.token = token
                log("CSRF token from", path, "len", len(self.token))
                return page
            log("WARNING: no CSRF token found on", path,
                "page len", len(page))
        log("WARNING: no CSRF token from any of", candidates,
            "- continuing with token",
            "from earlier page" if self.token else "None",
            "(POSTs will still be sent)")
        return last_page


# ---------------------------------------------------------------- games
def _first(d, *keys):
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ""):
            return d[k]
    return None


def _to_int(v):
    try:
        return int(float(str(v).strip()))
    except (TypeError, ValueError):
        return None


def normalize_game(raw, year, kind):
    """Map one official game record (field names vary) to app fields."""
    date_raw = str(_first(raw, "GameDate", "GameDateTimeS", "GameDateTime",
                          "Date", "gameDate") or "")
    m = re.search(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})", date_raw)
    if not m:
        return None
    date = "%04d-%02d-%02d" % (int(m.group(1)), int(m.group(2)),
                               int(m.group(3)))
    time_raw = str(_first(raw, "GameDateTimeS", "GameTime", "StartTime",
                          "PreExeDate") or date_raw)
    tm = re.search(r"(\d{1,2}):(\d{2})", time_raw)
    time_str = "%02d:%s" % (int(tm.group(1)), tm.group(2)) if tm else ""
    home = str(_first(raw, "HomeTeamName", "HomeName", "HomeTeam") or "").strip()
    away = str(_first(raw, "VisitingTeamName", "AwayTeamName",
                       "VisitingName", "AwayTeam") or "").strip()
    if not home or not away:
        return None
    status = str(_first(raw, "GameStatus", "Status") or "")
    home_score = _to_int(_first(raw, "HomeTotalScore", "HomeScore"))
    away_score = _to_int(_first(raw, "VisitingTotalScore", "AwayScore",
                               "VisitingScore"))
    # Field semantics from the user's earlier scraper (ran against the
    # live site): IsGameStop='1' means postponed/cancelled, and
    # PresentStatus==1 means finished. GameStatus variants seen in the
    # wild: 1 scheduled, 2 in progress, 3/4/5 finished, 6 postponed.
    # Only trust scores for finished games; a scheduled game may carry
    # 0-0 placeholder scores.
    stopped = str(raw.get("IsGameStop") or "") == "1" or status == "6"
    finished = not stopped and (
        str(raw.get("PresentStatus") or "") == "1"
        or status in ("3", "4", "5")
        or (status not in ("1", "2") and home_score is not None
            and away_score is not None and (home_score or away_score)))
    if stopped:
        status = "延賽/取消"
    if not finished:
        home_score = away_score = None
    sno = _first(raw, "GameSno", "GameSeq", "Sno")
    return {
        "id": "%s-%s-%s" % (year, kind, sno if sno is not None
                            else date + home + away),
        "date": date,
        "time": time_str,
        "home": home,
        "away": away,
        "homeScore": home_score,
        "awayScore": away_score,
        "venue": str(_first(raw, "FieldAbbe", "FieldName", "Stadium",
                            "Place") or "").strip(),
        "status": status,
        "kind": str(_first(raw, "KindCode", "GameKind") or kind),
        "gameSno": sno,
        "winningPitcher": str(_first(raw, "WinningPitcherName",
                                     "WinPitcherName") or ""),
        "losingPitcher": str(_first(raw, "LosingPitcherName",
                                    "LosePitcherName") or ""),
        "savePitcher": str(_first(raw, "SavePitcherName",
                                  "CloserName") or ""),
        "mvp": str(_first(raw, "MvpName", "MVPName", "Mvp") or ""),
    }


def extract_game_records(payload_text):
    """Pull a list of game dicts out of whatever getgamedatas returned."""
    try:
        data = json.loads(payload_text)
    except ValueError:
        return None
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("GameDatas", "gameDatas", "Data", "data", "Games",
                    "games", "Result", "result"):
            if isinstance(data.get(key), list):
                return data[key]
        # dict of lists (e.g. grouped by date)
        records = []
        for value in data.values():
            if isinstance(value, list):
                records.extend(v for v in value if isinstance(v, dict))
        if records:
            return records
    return []


def fetch_games_official(client, year, kind, base=BASE, month=1,
                         keep_all=True):
    """One getgamedatas POST in the shape the user's earlier scraper
    proved against the live site: calendar='YYYY/MM/01', location='',
    kindCode, with RequestVerificationToken (set by refresh_token) +
    X-Requested-With + Referer=<base>/schedule headers. calendar=
    January returns the whole year, so keep_all skips the month
    filter; other months filter to that month (winter league)."""
    shape = {"calendar": "%04d/%02d/01" % (year, month),
             "location": "", "kindCode": kind}
    try:
        text = client.request(base + "/schedule/getgamedatas",
                              data=shape, referer=base + "/schedule")
    except urllib.error.HTTPError as e:
        log("WARNING games", base, year, month, kind,
            "failed: HTTP", e.code)
        return []
    except Exception as e:  # network etc.
        log("WARNING games", base, year, month, kind, "failed:", e)
        return []
    records = extract_game_records(text)
    if records is None:
        log("WARNING games", base, year, month, kind,
            "non-JSON response len=%d head=%r" % (len(text), text[:120]))
        return []
    games = [g for g in (normalize_game(r, year, kind)
                         for r in records) if g]
    if not keep_all:
        games = [g for g in games
                 if g["date"].startswith("%04d-%02d" % (year, month))]
    log("games", base, year, month, kind, "->", len(games),
        "usable of", len(records), "records")
    return games


def fetch_games_month(client, year, month, kind):
    """Back-compat wrapper: one month of one kind from cpbl.com.tw."""
    return fetch_games_official(client, year, kind, month=month,
                                keep_all=False)


# ------------------------------------------------------------ standings
class TableParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tables, self._table, self._row, self._cell = [], None, None, None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self._table = []
        elif tag == "tr" and self._table is not None:
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self._cell is not None:
            self._row.append(re.sub(r"\s+", " ",
                                    "".join(self._cell)).strip())
            self._cell = None
        elif tag == "tr" and self._row is not None:
            if any(self._row):
                self._table.append(self._row)
            self._row = None
        elif tag == "table" and self._table is not None:
            if self._table:
                self.tables.append(self._table)
            self._table = None

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)


def parse_tables(page_html):
    parser = TableParser()
    parser.feed(page_html)
    return parser.tables


def _num(text):
    m = re.search(r"-?\d+(?:\.\d+)?", str(text or ""))
    return float(m.group(0)) if m else None


def standings_from_tables(tables):
    """Find the W-L-T standings table among seasonaction's tables."""
    for table in tables:
        rows = []
        for cells in table:
            joined = " ".join(cells)
            team = next((t for t in TEAM_NAMES if t in joined), None)
            wlt = re.search(r"(\d+)\s*[-–]\s*(\d+)\s*[-–]\s*(\d+)", joined)
            if not team or not wlt:
                continue
            pct = next((float(c) for c in cells
                        if re.fullmatch(r"0?\.\d{3}", c.strip())), None)
            streak_m = re.search(r"(勝|敗|和)\s*(\d+)", joined)
            rows.append({
                "team": team,
                "w": int(wlt.group(1)), "l": int(wlt.group(2)),
                "t": int(wlt.group(3)),
                "pct": pct,
                "streak": (streak_m.group(0).replace(" ", "")
                           if streak_m else ""),
                "raw": cells,
            })
        if len(rows) >= 4:
            rows.sort(key=lambda r: -(r["pct"] or 0))
            for i, r in enumerate(rows):
                r["rank"] = i + 1
                r["played"] = r["w"] + r["l"] + r["t"]
            return rows
    return []


def fetch_standings(client, year):
    client.refresh_token("/standings/season")
    for shape in ({"year": str(year)},
                  {"Year": str(year)},
                  {"year": str(year), "kindCode": "A"},
                  {"Year": str(year), "KindCode": "A"}):
        try:
            text = client.request(BASE + "/standings/seasonaction",
                                  data=shape,
                                  referer=BASE + "/standings/season")
        except Exception as e:
            # HTTP status + response head already logged by _http_error.
            log("WARNING standings", year, "shape", list(shape),
                "failed:", e, "- trying next shape")
            continue
        tables = parse_tables(text)
        rows = standings_from_tables(tables)
        if rows:
            log("standings", year, "->", len(rows), "teams,",
                len(tables), "tables")
            # Keep the other official tables (team batting/pitching/
            # fielding) verbatim, capped, for the detail view.
            team_tables = [t[:12] for t in tables][:6]
            return rows, team_tables
        log("WARNING standings", year, "shape", list(shape),
            "tables", len(tables), "no W-L-T rows; head", text[:120])
    log("WARNING standings", year,
        "unavailable (all shapes failed); skipping standings,",
        "games for this year are still produced")
    return [], []


# --------------------------------------------------------------- leaders
def fetch_leaders(client, year):
    leaders = {}
    endpoints = {
        "summary": "/leaderboards/summary?gameKind=A&year=%d" % year,
        "prTableBatter": ("/leaderboards/pr-table?searchType=batter"
                          "&gameKind=A&year=%d" % year),
        "exitVelocityBatter": ("/leaderboards/exit-velocity"
                               "?searchType=batter&gameKind=A&year=%d" % year),
    }
    for name, path in endpoints.items():
        try:
            text = client.request(STATS_BASE + path,
                                  referer="https://stats.cpbl.com.tw/",
                                  accept="application/json")
            data = json.loads(text)
            if isinstance(data, list):
                data = data[:30]
            leaders[name] = data
            log("leaders", year, name, "ok")
        except Exception as e:
            log("WARNING leaders", year, name, "failed:", e)
    return leaders



# ------------------------------------------------------------- CubeLV MCP
# English / code team names -> the Chinese names the app frontend uses.
TEAM_EN_TO_ZH = {
    "ctbc brothers": "中信兄弟", "brothers": "中信兄弟",
    "chinatrust brothers": "中信兄弟", "bro": "中信兄弟",
    "uni-president 7-eleven lions": "統一7-ELEVEn獅",
    "uni-president lions": "統一7-ELEVEn獅", "uni-lions": "統一7-ELEVEn獅",
    "unilions": "統一7-ELEVEn獅", "uni lions": "統一7-ELEVEn獅",
    "uni": "統一7-ELEVEn獅", "統一獅": "統一7-ELEVEn獅",
    "rakuten monkeys": "樂天桃猿", "monkeys": "樂天桃猿",
    "rak": "樂天桃猿", "lamigo monkeys": "樂天桃猿",
    "fubon guardians": "富邦悍將", "guardians": "富邦悍將",
    "fub": "富邦悍將",
    "wei chuan dragons": "味全龍", "weichuan dragons": "味全龍",
    "dragons": "味全龍", "wcd": "味全龍",
    "tsg hawks": "台鋼雄鷹", "hawks": "台鋼雄鷹", "tsg": "台鋼雄鷹",
}
ZH_TEAMS = ["中信兄弟", "統一7-ELEVEn獅", "樂天桃猿", "富邦悍將",
            "味全龍", "台鋼雄鷹"]


def team_zh(value):
    """Any CubeLV team representation -> Chinese name (or original)."""
    if isinstance(value, dict):
        for key in ("nameZh", "zh", "chineseName", "name_zh", "teamZh"):
            if value.get(key):
                return team_zh(value[key])
        value = _first(value, "name", "team", "code", "id", "abbr") or ""
    name = str(value or "").strip()
    if name in ZH_TEAMS:
        return name
    return TEAM_EN_TO_ZH.get(name.lower(), name)


def _parse_mcp_body(text):
    """JSON-RPC body, tolerating SSE (data: lines) framing."""
    text = (text or "").strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            try:
                return json.loads(line[5:].strip())
            except ValueError:
                continue
    raise ValueError("non-JSON MCP response head=%r" % text[:200])


class CubeLVClient:
    """Minimal MCP streamable-HTTP client (stdlib only).

    post_fn(payload_dict) -> (status, headers_dict, text) is injectable
    for offline tests; the default transport is urllib with gzip.
    """

    def __init__(self, post_fn=None, sleep_fn=time.sleep):
        self.session_id = None
        self._id = 0
        self._post_fn = post_fn or self._urllib_post
        self._sleep = sleep_fn
        self.calls = 0
        self.rate_wait_total = 0   # seconds slept on rate limits (cap 300)
        self.tools = {}          # name -> inputSchema (from tools/list)
        self._initialized = False

    def _urllib_post(self, payload):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Accept-Encoding": "gzip",
            "User-Agent": "cpbl-ballpark-diary/2.2",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(
            CUBELV_URL, json.dumps(payload).encode("utf-8"), headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
                return resp.status, dict(resp.headers), raw.decode(
                    "utf-8", "replace")
        except urllib.error.HTTPError as e:
            raw = e.read() if e.fp is not None else b""
            if e.headers and e.headers.get("Content-Encoding") == "gzip":
                try:
                    raw = gzip.decompress(raw)
                except Exception:
                    pass
            return e.code, dict(e.headers or {}), raw.decode(
                "utf-8", "replace")

    def _rpc(self, method, params, _retried=False):
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id,
                   "method": method, "params": params}
        status, headers, text = self._post_fn(payload)
        sid = None
        for k, v in (headers or {}).items():
            if k.lower() == "mcp-session-id":
                sid = v
        if sid:
            self.session_id = sid
        if status == 400 and method != "initialize" and not _retried:
            # Docs: HTTP 400 -> send initialize again on a fresh session.
            log("CubeLV HTTP 400 on", method, "- re-initializing once")
            self.session_id = None
            self._initialized = False
            self.initialize()
            return self._rpc(method, params, _retried=True)
        if status >= 400:
            raise RuntimeError("CubeLV HTTP %s on %s head=%r"
                               % (status, method, text[:200]))
        body = _parse_mcp_body(text)
        if isinstance(body, dict) and body.get("error"):
            raise RuntimeError("CubeLV RPC error on %s: %r"
                               % (method, body["error"])[:300])
        return (body or {}).get("result") or {}

    def initialize(self):
        result = self._rpc("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "cpbl-ballpark-diary",
                           "version": "2.2"},
        })
        self._initialized = True
        log("CubeLV initialize ok, session",
            "set" if self.session_id else "none",
            "server", (result.get("serverInfo") or {}).get("name", "?"))
        try:
            self._rpc("notifications/initialized", {})
        except Exception as e:
            log("CubeLV notifications/initialized skipped:", e)
        return result

    def list_tools(self):
        if not self._initialized:
            self.initialize()
        result = self._rpc("tools/list", {})
        for tool in result.get("tools") or []:
            if isinstance(tool, dict) and tool.get("name"):
                self.tools[tool["name"]] = tool.get("inputSchema") or {}
        log("CubeLV tools:", sorted(self.tools))
        return self.tools

    def _enum_values(self, tool, *path):
        """Enum values for a nested argument, e.g. args.half, if declared."""
        node = self.tools.get(tool) or {}
        for key in path:
            props = node.get("properties") or {}
            node = props.get(key) or {}
            if not node:
                return []
        values = node.get("enum") or []
        return [str(v) for v in values]

    def call_tool(self, name, arguments, _rate_retried=False):
        """One tools/call; returns the parsed {data, source, page?} dict."""
        if not self._initialized:
            self.initialize()
        self.calls += 1
        result = self._rpc("tools/call",
                           {"name": name, "arguments": arguments})
        content = result.get("content") or []
        text = ""
        for part in content:
            if isinstance(part, dict) and part.get("type") == "text":
                text = part.get("text") or ""
                break
        if result.get("isError"):
            # A parameter-validation error mentioning "limit"/"range"
            # (e.g. "limit must be between 1 and 50") is NOT a rate
            # limit: waiting never fixes it. Only wait when the text
            # actually says to retry after some minutes, and cap the
            # total waiting across the whole run at 5 minutes so a
            # misclassified error can never hang the job for an hour.
            low = text.lower()
            validation = any(k in low for k in (
                "must be", "between", "invalid", "out of range",
                "1-50", "1 and 50", "too large", "exceeds maximum"))
            m = re.search(r"(\d+)\s*(?:minutes?|分鐘)", text)
            rate = (not validation and m and any(k in low for k in (
                "rate", "usage", "too many", "try again", "wait",
                "limit reached", "quota")))
            if rate and not _rate_retried:
                wait = int(m.group(1)) * 60 + 5
                remaining = 300 - self.rate_wait_total
                if remaining > 0:
                    wait = min(wait, remaining)
                    log("CubeLV rate limit on", name, "- waiting", wait,
                        "s (total waited", self.rate_wait_total + wait,
                        "of max 300) then retrying once:", text[:160])
                    self.rate_wait_total += wait
                    self._sleep(wait)
                    return self.call_tool(name, arguments,
                                          _rate_retried=True)
                log("CubeLV rate limit on", name,
                    "- wait budget exhausted, not waiting:", text[:160])
            raise RuntimeError("CubeLV tool %s error: %s"
                               % (name, text[:300]))
        if result.get("structuredContent") is not None:
            return result["structuredContent"]
        try:
            return json.loads(text)
        except ValueError:
            raise RuntimeError("CubeLV tool %s non-JSON text head=%r"
                               % (name, text[:200]))

    def call_paged(self, tool, method, args):
        """tools/call following page.nextOffset (offset sits next to
        method/args, per CubeLV docs) until the list is exhausted.
        Returns (rows, last_payload).

        Real-run lesson: a season came back with exactly `limit`
        rows and paging never advanced, so do not trust one field
        path. nextOffset is looked up in every plausible place
        (page / data.page / pagination / meta / top level, camelCase
        or snake_case); if a full page arrives with no nextOffset,
        synthesize offset = rows so far and keep going; if the
        server ignores offset and repeats a page, stop instead of
        looping (callers can fall back to date-range segments)."""
        rows, offset, payload, pages = [], None, {}, 0
        limit = args.get("limit")
        seen_pages = set()
        while True:
            arguments = {"method": method, "args": dict(args)}
            if offset is not None:
                arguments["offset"] = offset
            payload = self.call_tool(tool, arguments)
            pages += 1
            page_rows = extract_rows(payload)
            signature = tuple(
                str(_first(r, "id", "gameId", "name", "date") or
                    json.dumps(r, sort_keys=True, ensure_ascii=False))
                for r in page_rows)
            duplicate = bool(page_rows) and signature in seen_pages
            seen_pages.add(signature)
            if not duplicate:
                rows.extend(page_rows)
            next_offset = _next_offset(payload)
            synthetic = False
            if (next_offset is None and not duplicate and limit
                    and len(page_rows) >= int(limit)):
                # Full page, no cursor: page by cumulative count.
                next_offset = len(rows)
                synthetic = True
            log("CubeLV", tool, args, "page", pages, "rows",
                len(page_rows), "total", len(rows),
                "nextOffset", next_offset,
                "(synthetic)" if synthetic else "",
                "(duplicate page, offset ignored)" if duplicate else "")
            if (duplicate or not page_rows or next_offset is None
                    or next_offset == offset or pages > 60):
                break
            offset = next_offset
        return rows, payload



def _next_offset(payload):
    """nextOffset from any plausible CubeLV payload shape."""
    if not isinstance(payload, dict):
        return None
    containers = [payload]
    data = payload.get("data")
    if isinstance(data, dict):
        containers.append(data)
    for box in containers:
        for key in ("page", "pagination", "meta", "paging"):
            page = box.get(key)
            if isinstance(page, dict):
                for field in ("nextOffset", "next_offset", "next",
                              "cursor", "nextCursor"):
                    if page.get(field) is not None:
                        return page[field]
        for field in ("nextOffset", "next_offset", "nextCursor"):
            if box.get(field) is not None:
                return box[field]
    return None

def extract_rows(payload):
    """Pull the row list out of a CubeLV {data, source, page} payload."""
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if not isinstance(payload, dict):
        return []
    data = payload.get("data", payload)
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if isinstance(data, dict):
        for key in ("games", "standings", "players", "rows", "items",
                    "results", "list", "teams", "leaders", "data"):
            if isinstance(data.get(key), list):
                return [r for r in data[key] if isinstance(r, dict)]
        # dict of lists / dict of row-dicts
        rows = []
        for value in data.values():
            if isinstance(value, list):
                rows.extend(r for r in value if isinstance(r, dict))
            elif isinstance(value, dict) and _first(
                    value, "name", "team", "homeTeam", "date"):
                rows.append(value)
        return rows
    return []


def _taipei_date_time(raw):
    """(date, time) in Asia/Taipei from ISO / YYYYMMDD / naive strings."""
    text = str(raw or "").strip()
    m = re.match(r"^(\d{4})(\d{2})(\d{2})$", text)
    if m:
        return "%s-%s-%s" % m.groups(), ""
    m = re.search(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})"
                  r"(?:[T ](\d{1,2}):(\d{2})(?::(\d{2}))?)?"
                  r"\s*(Z|[+-]\d{2}:?\d{2})?", text)
    if not m:
        return "", ""
    year, mon, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    hh = int(m.group(4)) if m.group(4) else None
    mm = int(m.group(5)) if m.group(5) else 0
    tz = m.group(7)
    if hh is not None and tz:
        offset = 0
        if tz != "Z":
            sign = 1 if tz[0] == "+" else -1
            digits = tz[1:].replace(":", "")
            offset = sign * (int(digits[:2]) * 60 + int(digits[2:]))
        dt = datetime.datetime(year, mon, day, hh, mm) + \
            datetime.timedelta(minutes=8 * 60 - offset)
        return dt.strftime("%Y-%m-%d"), dt.strftime("%H:%M")
    date = "%04d-%02d-%02d" % (year, mon, day)
    return date, ("%02d:%02d" % (hh, mm)) if hh is not None else ""


def _kind_of(raw):
    stage = str(_first(raw, "stage", "kind", "gameKind", "type",
                       "series", "round") or "").lower()
    if stage in ("a", "c", "e"):
        return stage.upper()
    if "taiwan series" in stage or "championship" in stage or \
            "台灣大賽" in stage or "總冠軍" in stage:
        return "C"
    if "playoff" in stage or "challenge" in stage or "季後" in stage or \
            "挑戰賽" in stage or "外卡" in stage:
        return "E"
    return "A"   # regular / first half / second half / unknown


def normalize_cubelv_game(raw, year):
    date_source = ""
    for key in ("datetime", "dateTime", "gameDateTime", "date",
                "gameDate", "scheduledAt", "startTime"):
        value = raw.get(key)
        if value and re.search(r"\d{4}[-/]?\d{2}[-/]?\d{2}",
                               str(value)):
            date_source = value
            break
    date, time_str = _taipei_date_time(date_source)
    if not date:
        return None
    if not time_str:
        _, time_str = _taipei_date_time(
            _first(raw, "startTime", "time", "gameTime") or "")
        m = re.match(r"^(\d{1,2}):(\d{2})", str(
            _first(raw, "startTime", "time", "gameTime") or ""))
        if m and not time_str:
            time_str = "%02d:%s" % (int(m.group(1)), m.group(2))
    home = team_zh(_first(raw, "homeTeam", "home", "homeTeamName"))
    away = team_zh(_first(raw, "awayTeam", "away", "awayTeamName",
                          "visitingTeam", "visitorTeam"))
    if not home or not away:
        return None
    score = raw.get("score") if isinstance(raw.get("score"), dict) else {}
    home_score = _to_int(_first(raw, "homeScore", "homeRuns",
                                "homeTeamScore") if _first(
        raw, "homeScore", "homeRuns", "homeTeamScore") is not None
        else score.get("home"))
    away_score = _to_int(_first(raw, "awayScore", "awayRuns",
                                "awayTeamScore") if _first(
        raw, "awayScore", "awayRuns", "awayTeamScore") is not None
        else score.get("away"))
    status = str(_first(raw, "status", "gameStatus", "state") or "")
    low = status.lower()
    finished = any(k in low for k in
                   ("final", "finished", "complete", "ended", "完賽",
                    "結束")) or status in ("3", "4", "5")
    if not finished and not (status == "" and home_score is not None
                             and away_score is not None
                             and (home_score or away_score)):
        home_score = away_score = None
    venue = _first(raw, "stadium", "venue", "ballpark", "field",
                   "location")
    if isinstance(venue, dict):
        venue = _first(venue, "nameZh", "zh", "name", "chineseName")
    kind = _kind_of(raw)
    sno = _first(raw, "gameSno", "gameNumber", "gameNo", "number", "sno")
    gid = _first(raw, "id", "gameId", "game_id")
    return {
        "id": str(gid) if gid is not None else
              "%s-%s-%s-%s-%s" % (year, kind, date, home, away),
        "date": date,
        "time": time_str,
        "home": home,
        "away": away,
        "homeScore": home_score,
        "awayScore": away_score,
        "venue": str(venue or "").strip(),
        "status": status,
        "kind": kind,
        "gameSno": sno,
        "winningPitcher": str(_first(raw, "winningPitcher",
                                     "winPitcher") or ""),
        "losingPitcher": str(_first(raw, "losingPitcher",
                                    "losePitcher") or ""),
        "savePitcher": str(_first(raw, "savePitcher", "save") or ""),
        "mvp": str(_first(raw, "mvp", "MVP") or ""),
    }


def fetch_cubelv_games(cubelv, year):
    rows, last_error = None, None
    for args in ({"season": year, "limit": 200},
                 {"season": year},
                 {"season": str(year), "limit": 200}):
        try:
            rows, _ = cubelv.call_paged("get_games", "baseballGames",
                                        args)
            break
        except Exception as e:
            last_error = e
            log("WARNING CubeLV games", year, "args", args,
                "failed:", e, "- trying next shape")
    if rows is None:
        raise last_error
    if 200 <= len(rows) < 300:
        # Truncated at the page limit and offset paging did not
        # advance (real Actions run: exactly 200/season). A CPBL
        # season is 300-360 regular games plus playoffs, so re-fetch
        # in monthly date-range segments (each well under the limit)
        # and merge. Only triggered in the truncation band, so a
        # genuinely empty/future season costs no extra calls.
        log("CubeLV games", year, "only", len(rows),
            "rows - falling back to monthly from/to segments")
        import calendar as _calendar
        merged = {}
        def _key(raw):
            return str(_first(raw, "id", "gameId") or
                       json.dumps(raw, sort_keys=True,
                                  ensure_ascii=False))
        for raw in rows:
            merged[_key(raw)] = raw
        for month in range(3, 12):
            last_day = _calendar.monthrange(year, month)[1]
            seg_args = {"from": "%04d%02d01" % (year, month),
                        "to": "%04d%02d%02d" % (year, month, last_day),
                        "limit": 200}
            try:
                seg_rows, _ = cubelv.call_paged(
                    "get_games", "baseballGames", seg_args)
            except Exception as e:
                log("WARNING CubeLV games", year, "segment", seg_args,
                    "failed:", e)
                continue
            for raw in seg_rows:
                merged[_key(raw)] = raw
            log("CubeLV games", year, "segment", month, "rows",
                len(seg_rows), "merged total", len(merged))
        if len(merged) > len(rows):
            rows = list(merged.values())
    games, seen = [], set()
    for raw in rows:
        g = normalize_cubelv_game(raw, year)
        if g and g["date"].startswith(str(year)) and g["id"] not in seen:
            seen.add(g["id"])
            games.append(g)
    games.sort(key=lambda g: (g["date"], g["time"], str(g["gameSno"])))
    by_kind = {}
    for g in games:
        by_kind[g["kind"]] = by_kind.get(g["kind"], 0) + 1
    log("CubeLV games", year, "raw rows", len(rows), "usable",
        len(games), "by kind", by_kind)
    return games


def normalize_standing_row(raw):
    team = team_zh(_first(raw, "team", "name", "teamName"))
    if not team:
        return None
    w = _to_int(_first(raw, "wins", "w", "win"))
    l = _to_int(_first(raw, "losses", "l", "lose", "loss"))
    t = _to_int(_first(raw, "ties", "t", "tie", "draws")) or 0
    if w is None or l is None:
        m = re.search(r"(\d+)\s*[-–]\s*(\d+)\s*[-–]\s*(\d+)",
                      json.dumps(raw, ensure_ascii=False))
        if not m:
            return None
        w, l, t = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pct = _first(raw, "pct", "winningPercentage", "winPct", "percentage")
    try:
        pct = float(pct) if pct is not None else None
    except (TypeError, ValueError):
        pct = None
    if pct is None and (w + l):
        pct = round(w / (w + l), 3)
    gb = _first(raw, "gamesBehind", "gb", "gamesBack")
    try:
        gb = float(gb) if gb not in (None, "-", "") else None
    except (TypeError, ValueError):
        gb = None
    return {
        "team": team, "rank": _to_int(_first(raw, "rank", "position")),
        "w": w, "l": l, "t": t, "played": w + l + t,
        "pct": pct, "gb": gb,
        "streak": str(_first(raw, "streak") or ""),
        "last10": str(_first(raw, "last10", "lastTen") or ""),
        "homeRecord": str(_first(raw, "homeRecord", "home") or "")
                      if not isinstance(raw.get("home"), dict) else "",
        "awayRecord": str(_first(raw, "awayRecord", "away") or "")
                      if not isinstance(raw.get("away"), dict) else "",
        "runsFor": _to_int(_first(raw, "runsFor", "runsScored", "rs")),
        "runsAgainst": _to_int(_first(raw, "runsAgainst",
                                      "runsAllowed", "ra")),
        "gamesLeft": _to_int(_first(raw, "gamesLeft", "remaining")),
    }


def standings_from_games(games):
    """Full-season standings computed from finished regular games."""
    table = {}
    for g in games:
        if g["kind"] != "A" or g["homeScore"] is None:
            continue
        for team in (g["home"], g["away"]):
            table.setdefault(team, {"team": team, "w": 0, "l": 0, "t": 0,
                                    "runsFor": 0, "runsAgainst": 0})
        h, a = table[g["home"]], table[g["away"]]
        h["runsFor"] += g["homeScore"]; h["runsAgainst"] += g["awayScore"]
        a["runsFor"] += g["awayScore"]; a["runsAgainst"] += g["homeScore"]
        if g["homeScore"] > g["awayScore"]:
            h["w"] += 1; a["l"] += 1
        elif g["awayScore"] > g["homeScore"]:
            a["w"] += 1; h["l"] += 1
        else:
            h["t"] += 1; a["t"] += 1
    rows = list(table.values())
    for r in rows:
        r["played"] = r["w"] + r["l"] + r["t"]
        r["pct"] = round(r["w"] / (r["w"] + r["l"]), 3) if (r["w"] + r["l"]) else 0
        r.update({"gb": None, "streak": "", "last10": "",
                  "homeRecord": "", "awayRecord": "", "gamesLeft": None})
    rows.sort(key=lambda r: (-r["pct"], -r["w"], r["l"]))
    if rows:
        leader = rows[0]
        for i, r in enumerate(rows):
            r["rank"] = i + 1
            r["gb"] = ((leader["w"] - r["w"]) + (r["l"] - leader["l"])) / 2
    return rows


def fetch_cubelv_standings(cubelv, year, games):
    """Full-season standings; tolerant half values, games fallback."""
    declared = cubelv._enum_values("get_standings", "args", "half") or \
        cubelv._enum_values("get_standings", "half")
    candidates = []
    for value in declared + ["full", "all", "fullSeason", "season", None]:
        if value not in candidates:
            candidates.append(value)
    # Prefer a declared full-season value; never waste calls on halves
    # the schema says are the only options without trying full first.
    ordered = [v for v in candidates
               if v and ("full" in v.lower() or v.lower() in
                         ("all", "season", "total"))]
    ordered += [v for v in candidates if v not in ordered]
    for half in ordered:
        args = {"season": year}
        if half is not None:
            args["half"] = half
        try:
            rows, _ = cubelv.call_paged("get_standings",
                                        "baseballStandings", args)
        except Exception as e:
            log("WARNING CubeLV standings", year, "half", half,
                "failed:", e)
            continue
        standings = [r for r in (normalize_standing_row(x) for x in rows)
                     if r]
        if len(standings) >= 4:
            standings.sort(key=lambda r: (r["rank"] is None,
                                          r["rank"] or 99, -(r["pct"] or 0)))
            for i, r in enumerate(standings):
                if not r["rank"]:
                    r["rank"] = i + 1
            log("CubeLV standings", year, "half", half, "->",
                len(standings), "teams")
            return standings
        log("WARNING CubeLV standings", year, "half", half,
            "only", len(standings), "usable rows")
        if half is None:
            break
    computed = standings_from_games(games)
    log("CubeLV standings", year,
        "unavailable; computed from games ->", len(computed), "teams")
    return computed


# ---------------------------------------------------------------- players
# Stat keys tried when tools/list does not declare the enum. Core set
# only: each stat is one (paged) call and the no-sign-in budget is
# 120 calls/10 min across all years.
PLAYER_STATS_FALLBACK = ["battingAverage", "homeRuns", "hits", "rbi",
                         "stolenBases", "era", "wins", "saves",
                         "strikeouts"]
BATTING_KEYS = {
    "avg": ("battingAverage", "avg", "average", "ba"),
    "hr": ("homeRuns", "hr", "homeruns"),
    "rbi": ("rbi", "rbis", "runsBattedIn"),
    "hits": ("hits", "h"),
    "sb": ("stolenBases", "sb", "steals"),
    "obp": ("onBasePercentage", "obp"),
    "slg": ("sluggingPercentage", "slugging", "slg"),
    "ops": ("ops",),
    "bb": ("walks", "bb", "baseOnBalls"),
    "ab": ("atBats", "ab"),
    "games": ("games", "gamesPlayed", "g"),
}
PITCHING_KEYS = {
    "era": ("era", "earnedRunAverage"),
    "whip": ("whip",),
    "wins": ("wins", "w"),
    "losses": ("losses", "l"),
    "saves": ("saves", "sv", "save"),
    "holds": ("holds", "hld"),
    "strikeouts": ("strikeouts", "so", "k"),
    "innings": ("inningsPitched", "innings", "ip"),
    "games": ("gamesPitched", "appearances", "games", "g"),
    "kPer9": ("strikeoutsPerNine", "k9", "so9"),
}


def _stat_block(raw, keymap):
    block = {}
    sources = [raw]
    for nest in ("batting", "pitching", "stats", "line"):
        if isinstance(raw.get(nest), dict):
            sources.append(raw[nest])
    for out_key, aliases in keymap.items():
        for src in sources:
            value = _first(src, *aliases)
            if value is not None:
                block[out_key] = value
                break
    return block


def normalize_player(raw):
    name = str(_first(raw, "name", "playerName", "player") or "").strip()
    if isinstance(raw.get("player"), dict):
        name = str(_first(raw["player"], "name", "playerName") or name)
    if not name:
        return None
    team_raw = _first(raw, "team", "teamName")
    if isinstance(raw.get("player"), dict) and not team_raw:
        team_raw = _first(raw["player"], "team", "teamName")
    position = _first(raw, "position", "pos", "role")
    if isinstance(raw.get("player"), dict) and not position:
        position = _first(raw["player"], "position", "pos")
    return {
        "name": name,
        "team": team_zh(team_raw) if team_raw else "",
        "position": str(position or ""),
        "batting": _stat_block(raw, BATTING_KEYS),
        "pitching": _stat_block(raw, PITCHING_KEYS),
    }


def _merge_players(into, rows):
    for raw in rows:
        player = normalize_player(raw)
        if not player:
            continue
        key = (player["name"], player["team"])
        if key not in into:
            into[key] = player
            continue
        cur = into[key]
        if not cur["position"] and player["position"]:
            cur["position"] = player["position"]
        for block in ("batting", "pitching"):
            for k, v in player[block].items():
                cur[block].setdefault(k, v)


def _players_from_leaders(leaders):
    """Best-effort player rows buried in stats.cpbl leaders payloads."""
    rows = []

    def walk(node, depth=0):
        if depth > 6:
            return
        if isinstance(node, dict):
            if _first(node, "playerName", "name") and _first(
                    node, "teamName", "team", "avg", "era", "homeRuns"):
                rows.append(node)
            for value in node.values():
                walk(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                walk(value, depth + 1)

    walk(leaders or {})
    return rows


def fetch_players(cubelv, year, leaders):
    """All players we can get: CubeLV stat leaderboards (paged, merged
    and deduped) + any player rows in the official leaders payloads.
    Never raises: returns [] with a log line on total failure."""
    merged = {}
    try:
        declared = cubelv._enum_values("get_player_stats", "args",
                                       "stat") or cubelv._enum_values(
            "get_player_stats", "stat")
        stats = declared or PLAYER_STATS_FALLBACK
        # One unfiltered call first: if it returns a full roster-sized
        # list we save the per-stat calls entirely.
        try:
            rows, _ = cubelv.call_paged(
                "get_player_stats", "baseballPlayers",
                {"season": year, "limit": 50})
            _merge_players(merged, rows)
            log("CubeLV players", year, "unfiltered rows", len(rows),
                "unique", len(merged))
        except Exception as e:
            log("WARNING CubeLV players", year,
                "unfiltered call failed:", e)
        if len(merged) < 50:
            for stat in stats:
                try:
                    rows, _ = cubelv.call_paged(
                        "get_player_stats", "baseballPlayers",
                        {"season": year, "stat": stat, "limit": 50})
                except Exception as e:
                    log("WARNING CubeLV players", year, "stat", stat,
                        "failed:", e)
                    continue
                before = len(merged)
                _merge_players(merged, rows)
                log("CubeLV players", year, "stat", stat, "rows",
                    len(rows), "unique", len(merged),
                    "(+" + str(len(merged) - before) + ")")
    except Exception as e:
        log("WARNING CubeLV players", year, "crashed:", e)
    try:
        before = len(merged)
        _merge_players(merged, _players_from_leaders(leaders))
        if len(merged) != before:
            log("players", year, "official leaders added",
                len(merged) - before, "unique", len(merged))
    except Exception as e:
        log("WARNING players", year, "leaders merge failed:", e)
    players = sorted(merged.values(),
                     key=lambda p: (p["team"], p["name"]))
    log("players", year, "total", len(players))
    return players


def fetch_coaches(cubelv, year):
    """Coaches: only if CubeLV actually exposes a coach tool.
    Otherwise [] + explicit source-gap log; never fabricate a roster."""
    coach_tools = [name for name in cubelv.tools
                   if "coach" in name.lower()]
    if not coach_tools:
        log("coaches", year,
            "no source: CubeLV exposes no coach tool and stats.cpbl "
            "leaderboards carry no coaching staff; coaches=[]")
        return []
    coaches = []
    for tool in coach_tools:
        try:
            rows, _ = cubelv.call_paged(tool, "baseballCoaches",
                                        {"season": year, "limit": 50})
        except Exception as e:
            log("WARNING coaches", year, tool, "failed:", e)
            continue
        for raw in rows:
            name = str(_first(raw, "name", "coachName") or "").strip()
            if name:
                coaches.append({
                    "name": name,
                    "team": team_zh(_first(raw, "team", "teamName")),
                    "role": str(_first(raw, "role", "position",
                                       "title") or ""),
                })
    log("coaches", year, "total", len(coaches))
    return coaches


# ------------------------------------------------------------------ main
def scrape_official_year(client, year):
    """Legacy cpbl.com.tw scrape for one year (OFFICIAL_SCRAPE=1 only;
    the WAF fake-404s Actions IPs, so this is a fallback, not default).
    calendar=January returns the whole year: one POST per kind. If
    that yields nothing, fall back to per-month POSTs (Mar..Nov)."""
    client.refresh_token("/schedule")
    games, seen = [], set()

    def add(rows):
        for g in rows:
            if g["id"] not in seen:
                seen.add(g["id"])
                games.append(g)

    for kind in KINDS:
        add(fetch_games_official(client, year, kind, month=1))
        time.sleep(0.3)
    if not games:
        log("official January shape returned 0 games", year,
            "- trying per-month shapes")
        for kind in KINDS:
            for month in MONTHS:
                add(fetch_games_month(client, year, month, kind))
                time.sleep(0.3)
    games.sort(key=lambda g: (g["date"], g["time"], str(g["gameSno"])))
    return games


# ------------------------------------------------------- international
# Team-name translation + endpoints from the user's earlier scraper.
WBC_TEAM_ZH = {
    "Chinese Taipei": "中華台北", "Taiwan": "中華台北",
    "Japan": "日本", "Korea": "韓國", "South Korea": "韓國",
    "United States": "美國", "USA": "美國",
    "Dominican Republic": "多明尼加", "Venezuela": "委內瑞拉",
    "Puerto Rico": "波多黎各", "Mexico": "墨西哥", "Cuba": "古巴",
    "Canada": "加拿大", "Italy": "義大利", "Netherlands": "荷蘭",
    "Australia": "澳洲", "Panama": "巴拿馬", "Colombia": "哥倫比亞",
    "Israel": "以色列", "Great Britain": "英國", "Czechia": "捷克",
    "Czech Republic": "捷克", "Nicaragua": "尼加拉瓜",
    "Brazil": "巴西", "China": "中國", "Germany": "德國",
    "Spain": "西班牙", "France": "法國", "South Africa": "南非",
    "Philippines": "菲律賓", "Thailand": "泰國", "Pakistan": "巴基斯坦",
    "New Zealand": "紐西蘭", "Argentina": "阿根廷",
}


def _wbc_team_zh(name):
    return WBC_TEAM_ZH.get(str(name or "").strip(), str(name or "").strip())


def normalize_wbc_game(raw):
    """One MLB Stats API game -> app game fields (Taiwan time)."""
    try:
        dt = datetime.datetime.fromisoformat(
            str(raw["gameDate"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    dt = dt.astimezone(datetime.timezone(datetime.timedelta(hours=8)))
    teams = raw.get("teams") or {}
    away, home = teams.get("away") or {}, teams.get("home") or {}
    away_name = _wbc_team_zh((away.get("team") or {}).get("name"))
    home_name = _wbc_team_zh((home.get("team") or {}).get("name"))
    if not away_name or not home_name:
        return None
    status = (raw.get("status") or {}).get("abstractGameState") or ""
    finished = status == "Final"
    return {
        "id": "wbc-%s" % raw.get("gamePk"),
        "date": dt.strftime("%Y-%m-%d"),
        "time": dt.strftime("%H:%M"),
        "home": home_name,
        "away": away_name,
        "homeScore": _to_int(home.get("score")) if finished else None,
        "awayScore": _to_int(away.get("score")) if finished else None,
        "venue": str((raw.get("venue") or {}).get("name") or ""),
        "status": status,
        "kind": "WBC",
        "league": "WBC 世界棒球經典賽",
        "gameSno": raw.get("gamePk"),
        "winningPitcher": "", "losingPitcher": "",
        "savePitcher": "", "mvp": "",
    }


def fetch_wbc(get_fn=None, now=None):
    """WBC schedule/results from the MLB Stats API (sportId=51).

    One request covering roughly the last 5 years through the next
    tournament window. Best-effort: any failure logs and returns [].
    get_fn(url) -> text is injectable for offline tests."""
    now = now or datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=8)))
    start = "%04d-01-01" % (now.year - 4)
    end = "%04d-12-31" % (now.year + 4)
    url = MLB_STATSAPI + "?" + urllib.parse.urlencode(
        {"sportId": 51, "startDate": start, "endDate": end})
    try:
        if get_fn is not None:
            text = get_fn(url)
        else:
            req = urllib.request.Request(
                url, headers={"User-Agent": UA,
                              "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
                text = raw.decode("utf-8", "replace")
        payload = json.loads(text)
    except Exception as e:
        log("WARNING WBC fetch failed:", e, "- skipping")
        return []
    games, seen = [], set()
    for day in payload.get("dates") or []:
        for raw in day.get("games") or []:
            series = str(raw.get("seriesDescription") or "")
            if series and "Classic" not in series \
                    and "World Baseball" not in series:
                continue
            g = normalize_wbc_game(raw)
            if g and g["id"] not in seen:
                seen.add(g["id"])
                games.append(g)
    games.sort(key=lambda g: (g["date"], g["time"], str(g["gameSno"])))
    log("WBC games", len(games), "range", start, "to", end)
    return games


def fetch_winter_league(client, year):
    """Asia Winter League (awb.cpbl.com.tw), same getgamedatas API.

    Kinds/months from the user's earlier scraper (kinds P/C/E/A,
    calendar months 1/11/12 - the season spans Nov..Dec). Best-effort:
    failure logs and returns []."""
    try:
        client.refresh_token("/schedule", base=AWB_BASE)
        games, seen = [], set()
        for kind in ("P", "C", "E", "A"):
            for month in (1, 11, 12):
                rows = fetch_games_official(
                    client, year, kind, base=AWB_BASE, month=month,
                    keep_all=(month == 1))
                for g in rows:
                    if g["id"] in seen:
                        continue
                    seen.add(g["id"])
                    g = dict(g)
                    g["id"] = "awb-" + str(g["id"])
                    g["kind"] = "AWB"
                    g["league"] = "亞洲冬盟"
                    games.append(g)
                time.sleep(0.3)
        games.sort(key=lambda g: (g["date"], g["time"],
                                  str(g["gameSno"])))
        log("winter league games", year, len(games))
        return games
    except Exception as e:
        log("WARNING winter league fetch failed:", e, "- skipping")
        return []


def scrape(years, cubelv=None, client=None):
    cubelv = cubelv or CubeLVClient()
    official = os.environ.get("OFFICIAL_SCRAPE", "").strip() == "1"
    log("official cpbl.com.tw scrape",
        "ENABLED (fallback)" if official else
        "skipped (WAF blocks Actions IPs; OFFICIAL_SCRAPE=1 to try)")
    try:
        cubelv.list_tools()
    except Exception as e:
        log("WARNING CubeLV tools/list failed:", e,
            "- continuing with tolerant argument shapes")
    now_year = datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=8))).year
    seasons = {}
    leader_client = client  # created lazily once, reused every year
    for year in years:
        games = []
        try:
            games = fetch_cubelv_games(cubelv, year)
        except Exception as e:
            log("WARNING CubeLV games", year, "failed:", e)
        if not games and official:
            try:
                leader_client = leader_client or Client()
                games = scrape_official_year(leader_client, year)
                log("official fallback games", year, len(games))
            except Exception as e:
                log("WARNING official fallback", year, "crashed:", e)
        future_empty = year > now_year and not games
        if future_empty:
            log("season", year, "no games yet (future season);",
                "standings/players/leaders skipped, not a failure")
            standings, leaders, players, coaches = [], {}, [], []
        else:
            try:
                standings = fetch_cubelv_standings(cubelv, year, games)
            except Exception as e:
                log("WARNING standings", year, "crashed:", e)
                standings = standings_from_games(games)
            try:
                leader_client = leader_client or Client()
                leaders = fetch_leaders(leader_client, year)
            except Exception as e:
                log("WARNING leaders", year, "crashed:", e, "- skipping")
                leaders = {}
            players = fetch_players(cubelv, year, leaders)
            coaches = fetch_coaches(cubelv, year)
        seasons[str(year)] = {
            "games": games,
            "standings": standings,
            "teamTables": [],
            "leaders": leaders,
            "players": players,
            "coaches": coaches,
        }
        finished = sum(1 for g in games if g["homeScore"] is not None)
        log("season", year, "games", len(games), "finished", finished,
            "standings", len(standings), "players", len(players),
            "coaches", len(coaches))
    log("CubeLV tool calls used:", cubelv.calls,
        "(no-sign-in budget 120/10min)")
    # International: WBC (MLB Stats API) + Asia Winter League
    # (awb.cpbl.com.tw). Both best-effort, never fail validation.
    wbc_games = fetch_wbc()
    winter_games, winter_seen = [], set()
    try:
        leader_client = leader_client or Client()
        for wyear in (now_year - 1, now_year):
            for g in fetch_winter_league(leader_client, wyear):
                key = (g["date"], g["time"], g["home"], g["away"])
                if key not in winter_seen:
                    winter_seen.add(key)
                    winter_games.append(g)
    except Exception as e:
        log("WARNING winter league crashed:", e, "- skipping")
    winter_games.sort(key=lambda g: (g["date"], g["time"]))
    log("international WBC", len(wbc_games),
        "winterLeague", len(winter_games))
    return {
        "updatedAt": datetime.datetime.now(
            datetime.timezone(datetime.timedelta(hours=8))).isoformat(),
        "source": CUBELV_SOURCE + ("; WBC: MLB Stats API "
                                   "(statsapi.mlb.com, sportId=51); "
                                   "Asia Winter League: "
                                   "awb.cpbl.com.tw"),
        "seasons": seasons,
        "international": {"wbc": wbc_games,
                          "winterLeague": winter_games},
    }


def validate(data, years, now=None):
    """Refuse to publish a scrape that is clearly broken/incomplete.

    Completed seasons (2023..last year, plus this year from November)
    must have >=250 regular-season games (full season is 360; 2023
    five-team season was 300). A future season with no schedule yet is
    fine and never fails validation.
    """
    problems = []
    now = now or datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=8)))
    total = sum(len(s["games"]) for s in data["seasons"].values())
    if total < 100:
        problems.append("only %d games total across %s" % (total, years))
    for year in years:
        games = data["seasons"].get(str(year), {}).get("games", [])
        regular = [g for g in games if g["kind"] == "A"]
        completed = year < now.year or \
            (year == now.year and now.month >= 11)
        if completed and len(regular) < 250:
            problems.append("%d regular-season games=%d (<250)"
                            % (year, len(regular)))
        elif year == now.year and now.month >= 5 and len(regular) < 30:
            problems.append("%d regular-season games=%d in month %d"
                            % (year, len(regular), now.month))
    return problems


def main(argv):
    probe = "--probe" in argv
    args = [a for a in argv[1:] if not a.startswith("--")]
    out_path = args[0] if args else "data/cpbl-data.json"
    env_years = os.environ.get("YEARS", "").strip()
    if env_years:
        years = [int(y) for y in env_years.split(",") if y.strip()]
    else:
        this_year = datetime.datetime.now(
            datetime.timezone(datetime.timedelta(hours=8))).year
        # CubeLV coverage starts 2023; include next year so its
        # schedule appears as soon as it is published.
        years = list(range(2023, this_year + 2))
    log("years", years, "output", out_path, "probe", probe)
    data = scrape(years)
    problems = validate(data, years)
    if problems:
        print("ERROR: scrape validation failed; keeping previous data:",
              file=sys.stderr)
        for p in problems:
            print("  -", p, file=sys.stderr)
        print("  diagnosis: see [scrape] WARNING lines above for the "
              "per-page/per-shape HTTP status and response heads "
              "(CubeLV games/standings/players per year; official "
              "cpbl.com.tw is WAF-blocked from Actions IPs and only "
              "runs with OFFICIAL_SCRAPE=1); "
              "previous data file was NOT overwritten.",
              file=sys.stderr)
        return 1
    if probe:
        log("probe ok; not writing output")
        return 0
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, out_path)
    log("wrote", out_path, os.path.getsize(out_path), "bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
