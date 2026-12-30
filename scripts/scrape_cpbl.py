#!/usr/bin/env python3
"""Scrape complete CPBL data from the official site (cpbl.com.tw).

Why: TheSportsDB's free API only returns ~15 CPBL games, so standings
computed from it are wrong. This scraper runs in GitHub Actions (daily)
and produces one JSON that encrypt_data.py turns into
data/cpbl-data.enc.js for the app to download and decrypt.

Endpoints used (all public, no login; CSRF token + cookies required):
  GET  /schedule                       -> RequestVerificationToken
  POST /schedule/getgamedatas          -> games for a month (JSON)
  GET  /standings/season               -> token
  POST /standings/seasonaction         -> standings tables (HTML)
  GET  https://stats.cpbl.com.tw/api/proxy/v1/leaderboards/summary
       ?gameKind=A&year=YYYY           -> advanced leaders summary (JSON)
  GET  .../leaderboards/pr-table?searchType=batter&gameKind=A&year=YYYY
  GET  .../leaderboards/exit-velocity?searchType=batter&gameKind=A&year=YYYY

The official site has changed parameter names before, so the games
request tries several known parameter shapes and the parsers accept
both JSON field-name variants and HTML tables. Every step logs what it
got; if the result fails validation the script exits non-zero and does
NOT touch the previous output file, so a bad scrape never overwrites
good data.

Output JSON:
  {updatedAt, source, seasons: {YYYY: {games: [...], standings: [...],
   teamTables: [...], leaders: {...}}}}

Game fields align with the app frontend: id, date (YYYY-MM-DD, Taiwan),
time (HH:MM), home, away (Chinese team names), homeScore, awayScore
(null when not finished), venue, status, kind (A=regular, C=Taiwan
Series, E=playoff challenge), gameSno, winningPitcher, losingPitcher,
savePitcher, mvp.

Transport: curl_cffi with Chrome TLS impersonation when available
(the site WAF returns 403 to plain urllib from datacenter IPs, e.g.
GitHub Actions); falls back to stdlib urllib otherwise. The workflow
pip-installs curl_cffi before scraping. Env: YEARS="2026,2025" to
override the default (current year + previous 5). --probe prints
endpoint diagnostics.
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
        self._warmed_up = False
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
            headers["Sec-Fetch-Site"] = (
                "same-origin" if url.startswith(BASE + "/") else "same-site")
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

    def _warm_up(self):
        """Visit the homepage once so WAF/session cookies get set."""
        if self._warmed_up:
            return
        self._warmed_up = True
        try:
            page = self.request(BASE + "/", accept="text/html",
                                _retried=True)
            log("warm-up GET / ok")
            token = self._extract_token(page)
            if token and not self.token:
                self.token = token
                log("CSRF token from warm-up / len", len(token))
        except Exception as e:
            log("WARNING warm-up GET / failed:", e)

    @staticmethod
    def _extract_token(page):
        for pattern in (r"RequestVerificationToken:\s*'([^']+)'",
                        r'RequestVerificationToken:\s*"([^"]+)"',
                        r'name="__RequestVerificationToken"[^>]*value="([^"]+)"',
                        r'"RequestVerificationToken"\s*:\s*"([^"]+)"'):
            m = re.search(pattern, page or "")
            if m:
                return m.group(1)
        return None

    def refresh_token(self, page_path):
        """Best-effort CSRF token fetch; never raises.

        The WAF has been seen answering a fake 404 for /schedule from
        datacenter IPs while / loads fine, so try the requested page
        first, then other pages that embed the same token. If every
        page fails (or none carries a token), log a warning and carry
        on: POSTs are still sent, just without the token header, and
        the validation gate decides whether the scrape is usable.
        """
        self._warm_up()
        candidates = []
        for path in (page_path, "/", "/standings/season", "/news"):
            if path not in candidates:
                candidates.append(path)
        last_page = ""
        for path in candidates:
            try:
                page = self.request(BASE + path, accept="text/html")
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
    # GameStatus: 1 scheduled, 2 in progress, 3/4 finished (site variants),
    # 6 postponed/cancelled. Only trust scores for finished-looking games;
    # a scheduled game may carry 0-0 placeholder scores.
    finished = status in ("3", "4", "5") or (
        status not in ("1", "2", "6") and home_score is not None
        and away_score is not None and (home_score or away_score))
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


def fetch_games_month(client, year, month, kind):
    """Try the known getgamedatas parameter shapes for one month."""
    first = "%04d/%02d/01" % (year, month)
    shapes = [
        {"calendar": first, "kindCode": kind, "location": ""},
        {"Calendar": first, "KindCode": kind},
        {"kindCode": kind, "year": str(year), "month": str(month)},
        {"KindCode": kind, "Year": str(year), "Month": str(month)},
        {"calendar": "%04d-%02d" % (year, month), "kindCode": kind},
    ]
    last_error = ""
    for shape in shapes:
        try:
            text = client.request(BASE + "/schedule/getgamedatas",
                                  data=shape, referer=BASE + "/schedule")
        except urllib.error.HTTPError as e:
            # _http_error already logged status + response head.
            last_error = "HTTP %s" % e.code
            log("WARNING games", year, month, kind, "shape", list(shape),
                "failed:", last_error, "- trying next shape")
            continue
        except Exception as e:  # network etc.
            last_error = str(e)
            log("WARNING games", year, month, kind, "shape", list(shape),
                "failed:", last_error, "- trying next shape")
            continue
        records = extract_game_records(text)
        if records is None:
            last_error = "non-JSON response len=%d head=%r" % (
                len(text), text[:120])
            log("WARNING games", year, month, kind, "shape", list(shape),
                "failed:", last_error, "- trying next shape")
            continue
        games = [g for g in (normalize_game(r, year, kind)
                             for r in records) if g]
        games = [g for g in games
                 if g["date"].startswith("%04d-%02d" % (year, month))]
        if games:
            log("games", year, month, kind, "shape", list(shape),
                "->", len(games))
            return games
        last_error = "0 usable games (records=%d)" % len(records)
        log("WARNING games", year, month, kind, "shape", list(shape),
            "failed:", last_error, "- trying next shape")
    log("WARNING games", year, month, kind,
        "all parameter shapes failed, last error:", last_error)
    return []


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


# ------------------------------------------------------------------ main
def scrape(years):
    client = Client()
    seasons = {}
    for year in years:
        client.refresh_token("/schedule")
        games, seen = [], set()
        for kind in KINDS:
            for month in MONTHS:
                for g in fetch_games_month(client, year, month, kind):
                    if g["id"] not in seen:
                        seen.add(g["id"])
                        games.append(g)
                time.sleep(0.3)   # be polite to the official site
        games.sort(key=lambda g: (g["date"], g["time"], str(g["gameSno"])))
        try:
            standings, team_tables = fetch_standings(client, year)
        except Exception as e:
            log("WARNING standings", year, "crashed:", e,
                "- skipping standings, keeping games")
            standings, team_tables = [], []
        try:
            leaders = fetch_leaders(client, year)
        except Exception as e:
            log("WARNING leaders", year, "crashed:", e, "- skipping")
            leaders = {}
        seasons[str(year)] = {
            "games": games,
            "standings": standings,
            "teamTables": team_tables,
            "leaders": leaders,
        }
        finished = sum(1 for g in games if g["homeScore"] is not None)
        log("season", year, "games", len(games), "finished", finished,
            "standings", len(standings))
    return {
        "updatedAt": datetime.datetime.now(
            datetime.timezone(datetime.timedelta(hours=8))).isoformat(),
        "source": "CPBL official site cpbl.com.tw (scraped daily)",
        "seasons": seasons,
    }


def validate(data, years):
    """Refuse to publish a scrape that is clearly broken/incomplete."""
    problems = []
    total = sum(len(s["games"]) for s in data["seasons"].values())
    if total < 100:
        problems.append("only %d games total across %s" % (total, years))
    now = datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=8)))
    for year in years:
        games = data["seasons"].get(str(year), {}).get("games", [])
        regular = [g for g in games if g["kind"] == "A"]
        # A full CPBL regular season is 360 games (6 teams x 120 / 2);
        # older 5-team seasons were 300. Past seasons must be near-full.
        if year < now.year and len(regular) < 250:
            problems.append("%d regular-season games=%d (<250)"
                            % (year, len(regular)))
        if year == now.year and now.month >= 5 and len(regular) < 30:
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
        years = list(range(this_year, this_year - 6, -1))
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
              "(e.g. WAF fake 404 on /schedule from datacenter IPs); "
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
