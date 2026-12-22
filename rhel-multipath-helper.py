#!/usr/bin/env python3
"""
rhel-multipath-helper - asystent dodawania dysków z macierzy (RHEL 8/9, dm-multipath).

TYLKO ODCZYT: skrypt niczego nie zmienia. Sprawdza stan maszyny, rozpoznaje jak
zrobione są istniejące dyski i WYPISUJE komendy, które wykonujesz samodzielnie.
Po każdym kroku uruchom go ponownie - pokaże następny.

Przykłady (jako root):
  ./rhel-multipath-helper.py                                   # przegląd + wykrycie nowych dysków
  ./rhel-multipath-helper.py --node 1 -f dyski.txt             # węzeł, który partycjonuje
  ./rhel-multipath-helper.py --node 2 -f dyski.txt             # drugi węzeł (te same LUN-y)
  ./rhel-multipath-helper.py --node 1 00:10:21 dane_01 00:10:22 dane_02

dyski.txt - w każdej linii: <LDEV albo pełny WWID> <alias>
  00:10:21 dane_01
  00:10:22 dane_02
"""

import argparse
import fnmatch
import glob
import grp
import json
import os
import pwd
import re
import subprocess
import sys
from collections import Counter

ROOT = ""                       # prefiks ścieżek, podmieniany tylko w testach
CONF = "/etc/multipath.conf"
MIB = 1024 * 1024
HITACHI = "360060e80"           # NAA Hitachi / HPE XP
LVM_TYPES = {"8e", "e6d6d379-f507-44c2-a23c-238f2a3df928"}
LINUX_TYPES = {"83", "0fc63daf-8483-4772-8e79-3d69d8477de4"}

TTY = sys.stdout.isatty()


def col(code, text):
    return f"\033[{code}m{text}\033[0m" if TTY else text


def section(t): print("\n" + col("1;94", f"=== {t} ==="))
def ok(t):      print(col("92", "[OK]    ") + t)
def info(t):    print(col("96", "[INFO]  ") + t)
def warn(t):    print(col("93", "[UWAGA] ") + t)
def stop(t):    print(col("91", "[STOP]  ") + t)
def cmd(t):     print("    " + col("1", t))


# ── Odczyt systemu ────────────────────────────────────────────────────────────

# Jedyne programy, które skrypt uruchamia - wszystkie wyłącznie w trybie odczytu.
READ_ONLY = (
    ("systemctl", "is-active"),
    ("sfdisk", "--json"),
    ("wipefs", "--no-act"),
)


def run(*args):
    """Zwraca (rc, stdout); rc=None gdy komendy nie dało się uruchomić."""
    if tuple(args[:2]) not in READ_ONLY:
        raise RuntimeError(f"komenda spoza listy tylko-do-odczytu: {args}")
    try:
        r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=30)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None, ""


def read(path):
    try:
        with open(ROOT + path, errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def ls(path):
    try:
        return sorted(os.listdir(ROOT + path))
    except OSError:
        return []


class Disk:
    def __init__(self, wwid):
        self.wwid = wwid
        self.paths = []         # sdX
        self.dm = None          # dm-N mapy multipath
        self.name = None        # obecna nazwa w /dev/mapper
        self.parts = {}         # nr partycji -> (dm-N, nazwa)

    @property
    def kname(self):
        return self.dm or (self.paths[0] if self.paths else None)

    @property
    def dev(self):
        return f"/dev/{self.kname}"

    @property
    def size(self):
        return int(read(f"/sys/block/{self.kname}/size") or 0) * 512

    @property
    def array(self):
        """Część WWID wspólna dla wszystkich LUN-ów jednej macierzy Hitachi."""
        return self.wwid[:-4] if self.wwid.startswith(HITACHI) else None

    @property
    def ldev(self):
        if self.wwid.startswith(HITACHI):
            return f"{self.wwid[-4:-2]}:{self.wwid[-2:]}"
        return "-"


def scan_disks():
    """Buduje obraz dysków wyłącznie z sysfs. Zwraca ({wwid: Disk}, {nazwa dm: uuid})."""
    disks, dm_names = {}, {}
    blocks = ls("/sys/block")
    for b in blocks:
        if b.startswith("sd"):
            raw = read(f"/sys/block/{b}/device/wwid").lower()
            kind, _, rest = raw.partition(".")
            prefix = {"naa": "3", "eui": "2"}.get(kind)
            if prefix and rest:
                w = prefix + rest
                disks.setdefault(w, Disk(w)).paths.append(b)
    for b in blocks:
        if not b.startswith("dm-"):
            continue
        name, uuid = read(f"/sys/block/{b}/dm/name"), read(f"/sys/block/{b}/dm/uuid")
        dm_names[name] = uuid
        m = re.match(r"(?:part(\d+)-)?mpath-(.+)$", uuid)
        if not m:
            continue
        w = m.group(2).lower()
        d = disks.setdefault(w, Disk(w))
        if m.group(1):
            d.parts[int(m.group(1))] = (b, name)
        else:
            d.dm, d.name = b, name
            d.paths = ls(f"/sys/block/{b}/slaves") or d.paths
    return disks, dm_names


def part_table(dev):
    """dict z tablicą partycji, albo None gdy jej brak / nie da się odczytać."""
    rc, out = run("sfdisk", "--json", dev)
    if rc != 0:
        return None
    try:
        return json.loads(out)["partitiontable"]
    except (ValueError, KeyError):
        return None


def emptiness(dev):
    """('empty'|'used'|'unknown', opis). Każda wątpliwość = nie 'empty'."""
    rc, out = run("wipefs", "--no-act", dev)
    if rc != 0:
        return "unknown", "wipefs nie odczytał urządzenia"
    if out.strip():
        return "used", "sygnatury: " + "; ".join(
            " ".join(l.split()) for l in out.strip().splitlines()[1:])
    try:
        with open(ROOT + dev, "rb") as f:
            head = f.read(MIB)
    except OSError as e:
        return "unknown", f"nie można czytać {dev}: {e}"
    if len(head) < MIB:
        return "unknown", "nie udało się odczytać pierwszego 1 MiB"
    if any(head):
        return "used", "brak znanej sygnatury, ale pierwszy 1 MiB NIE jest wyzerowany"
    return "empty", "brak sygnatur, pierwszy 1 MiB to same zera"


def asm_label(d):
    """Etykieta z nagłówka Oracle ASM ('' = dysk ASM bez etykiety), None = to nie ASM."""
    for k in filter(None, [d.dm, *(p[0] for p in d.parts.values())]):
        try:
            with open(f"{ROOT}/dev/{k}", "rb") as f:
                head = f.read(512)
        except OSError:
            continue
        if head[32:40] == b"ORCLDISK":
            return head[40:64].split(b"\0")[0].decode("ascii", "replace").strip()
    return None


def permission_sources(user, group):
    """Szuka, co nadaje właściciela dyskom. Zwraca [(plik, linia)]."""
    names = {user, group}
    try:
        names |= {str(pwd.getpwnam(user).pw_uid), str(grp.getgrnam(group).gr_gid)}
    except KeyError:
        pass
    alt = "|".join(map(re.escape, sorted(names)))
    sets = re.compile(rf'(OWNER|GROUP)\s*:?=\s*"({alt})"')
    chown = re.compile(rf"\b(chown|chgrp|setfacl)\b.*\b({alt})\b")
    hits = []
    for base in ("/etc/udev/rules.d", "/run/udev/rules.d", "/usr/lib/udev/rules.d"):
        for f in ls(base):
            for line in read(f"{base}/{f}").replace("\\\n", " ").splitlines():
                line = " ".join(line.split())
                if line.startswith("#") or not (sets.search(line) or chown.search(line)):
                    continue
                kern = re.search(r'KERNEL\s*==\s*"([^"]*)"', line)
                # reguły dla innych urządzeń (np. /dev/asm/* z ACFS) nas nie dotyczą
                if kern and not any(fnmatch.fnmatch(dev, pat) for pat in kern.group(1).split("|")
                                    for dev in ("dm-1", "dm-10", "dm-100")):
                    continue
                hits.append((f"{base}/{f}", line))
    others = ["/etc/rc.d/rc.local", "/etc/crontab", "/var/spool/cron/root"]
    others += [f"/etc/systemd/system/{f}" for f in ls("/etc/systemd/system") if f.endswith(".service")]
    others += [f"/etc/cron.d/{f}" for f in ls("/etc/cron.d")]
    for f in others:
        hits += [(f, l.strip()) for l in read(f).splitlines()
                 if chown.search(l) and not l.lstrip().startswith("#")]
    for f in ("/etc/sysconfig/oracleasm", "/etc/sysconfig/oracleasm-_dev_oracleasm"):
        hits += [(f, l.strip()) for l in read(f).splitlines()
                 if re.match(r"ORACLEASM_(ENABLED|UID|GID|SCANORDER|SCANEXCLUDE)=", l)]
    return hits


def usage(d):
    """Kto używa dysku lub jego partycji: LVM / montowanie / właściciel urządzenia."""
    found = set()
    mounts = {l.split()[2] for l in read("/proc/self/mountinfo").splitlines() if l}
    part_dms = {p[0] for p in d.parts.values()}
    for k in filter(None, [d.dm, *d.paths, *part_dms]):
        if read(f"/sys/block/{k}/dev") in mounts:
            found.add("zamontowany")
        for h in ls(f"/sys/block/{k}/holders"):
            if h == d.dm or h in part_dms:
                continue
            uuid = read(f"/sys/block/{h}/dm/uuid")
            found.add("LVM" if uuid.startswith("LVM-") else f"używa go {h}")
    if asm_label(d) is not None:
        found.add("ASM")
    for path in d.paths:        # partycje sdXn użyte z pominięciem multipath
        for sub in ls(f"/sys/block/{path}"):
            if sub.startswith(path) and read(f"/sys/block/{path}/{sub}/dev") in mounts:
                found.add(f"zamontowany przez {sub}")
            if sub.startswith(path) and ls(f"/sys/block/{path}/{sub}/holders"):
                found.add(f"używana partycja {sub}")
    return found


def owner(d):
    k = d.parts[1][0] if 1 in d.parts else d.dm
    try:
        st = os.stat(f"{ROOT}/dev/{k}")
        return f"{pwd.getpwuid(st.st_uid).pw_name}:{grp.getgrgid(st.st_gid).gr_name}"
    except (OSError, KeyError):
        return "?"


# ── multipath.conf ────────────────────────────────────────────────────────────

class Conf:
    """Prosty parser: wpisy multipaths{}, wyjątki blacklisty i numery linii."""

    def __init__(self):
        self.entries = []           # {wwid, alias, file, line, extra}
        self.multipaths_end = None  # nr linii '}' sekcji multipaths w CONF
        self.exc_wwids = []         # wpisy wwid w blacklist_exceptions
        self.exc_end = None
        self.exists = bool(read(CONF))
        extra = sorted(glob.glob(ROOT + "/etc/multipath/conf.d/*.conf"))
        for f in [CONF] + [e[len(ROOT):] for e in extra]:
            self._parse(f)

    def _parse(self, path):
        stack, cur = [], None
        try:
            with open(ROOT + path, errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            return
        for no, line in enumerate(lines, 1):
            toks = re.findall(r'"[^"]*"|[{}]|[^\s{}"]+', re.sub(r"^\s*[#!].*|\s[#!].*", "", line))
            i = 0
            while i < len(toks):
                t = toks[i]
                if t == "}":
                    closed = stack.pop() if stack else None
                    if closed == "multipath" and cur is not None:
                        self.entries.append(cur)
                        cur = None
                    if path == CONF and not stack:
                        if closed == "multipaths":
                            self.multipaths_end = no
                        elif closed == "blacklist_exceptions":
                            self.exc_end = no
                    i += 1
                elif i + 1 < len(toks) and toks[i + 1] == "{":
                    stack.append(t)
                    if stack == ["multipaths", "multipath"]:
                        cur = dict(wwid="", alias="", file=path, line=no, extra={})
                    i += 2
                else:
                    val = toks[i + 1].strip('"') if i + 1 < len(toks) and toks[i + 1] != "}" else ""
                    if cur is not None:
                        if t == "wwid":
                            cur["wwid"] = val.lower()
                        elif t == "alias":
                            cur["alias"] = val
                        else:
                            cur["extra"][t] = val
                    elif stack == ["blacklist_exceptions"] and t == "wwid":
                        self.exc_wwids.append(val)
                    i += 2 if val or (i + 1 < len(toks) and toks[i + 1] == '""') else 1

    def by_wwid(self, w):
        return [e for e in self.entries if e["wwid"] == w]

    def by_alias(self, a):
        return [e for e in self.entries if e["alias"] == a]


# ── Dane wejściowe ────────────────────────────────────────────────────────────

def parse_targets(args, parser):
    pairs = []
    if args.file:
        try:
            with open(args.file) as f:
                for no, line in enumerate(f, 1):
                    t = line.split("#")[0].split()
                    if not t:
                        continue
                    if len(t) != 2:
                        parser.error(f"{args.file}:{no}: oczekiwano '<LDEV|WWID> <alias>'")
                    pairs.append((t[0], t[1]))
        except OSError as e:
            parser.error(str(e))
    if len(args.pary) % 2:
        parser.error("dyski podaj parami: <LDEV|WWID> <alias>")
    pairs += list(zip(args.pary[::2], args.pary[1::2]))
    seen = set()
    for ident, alias in pairs:
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){1,2}[0-9a-fA-F]{2}|[23][0-9a-fA-F]{16,32}", ident):
            parser.error(f"'{ident}' nie wygląda na LDEV (00:10:21) ani pełny WWID (3600...)")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", alias):
            parser.error(f"niedozwolony alias '{alias}' (litery, cyfry, _ . -)")
        # ten sam LDEV może wystąpić dwa razy (dwie macierze), pełny WWID i alias nie
        for key in ([alias] if ":" in ident else [ident.lower(), alias]):
            if key in seen:
                parser.error(f"'{key}' podano dwa razy")
            seen.add(key)
    return [(i.lower(), a) for i, a in pairs]


def match(ident, disks):
    """Zwraca listę dysków pasujących do LDEV / WWID."""
    if ":" not in ident:
        return [disks[ident]] if ident in disks else []
    tail = "".join(ident.split(":")[-2:])
    return [d for w, d in disks.items() if w.startswith(HITACHI) and w.endswith(tail)]


def arrays_by_prefix(disks):
    """{przedrostek aliasu (do pierwszego '_'): Counter(macierz)} z istniejących dysków."""
    res = {}
    for d in disks:
        if d.array and d.name and "_" in d.name:
            res.setdefault(d.name.split("_")[0], Counter())[d.array] += 1
    return res


def resolve(ident, alias, disks, existing):
    """Dopasowuje dysk z uwzględnieniem macierzy. Zwraca (stan błędu|None, Disk|None, opis)."""
    found = match(ident, disks)
    prefix = alias.split("_")[0]
    known = {d.array for d in existing if d.array}
    expected = set(arrays_by_prefix(existing).get(prefix, ())) if "_" in alias else set()
    if ":" not in ident:
        if not found:
            return "scan", None, "dysku nie widać w systemie"
        if len(expected) == 1 and found[0].array not in expected:
            return "stop", None, (f"ten WWID jest z innej macierzy niż pozostałe dyski '{prefix}_*' "
                                  f"({min(expected)}....) - sprawdź, czy nie zamieniono aliasów")
        return None, found[0], ""
    if len(expected) != 1 and len(known) == 1:
        expected = known
    if known and len(expected) != 1:
        return "stop", None, (f"LDEV-y powtarzają się na {len(known)} macierzach, a z przedrostka "
                              f"'{prefix}' nie da się ustalić, o którą chodzi - podaj pełny WWID")
    if expected:
        good = [d for d in found if d.array in expected]
        if not good:
            note = "dysku nie widać w systemie"
            if found:
                note += (f" (LDEV {ident} jest widoczny, ale z INNEJ macierzy: {found[0].wwid}; "
                         f"dyski '{prefix}_*' są z {min(expected)}....)")
            return "scan", None, note
        return None, good[0], ""
    if len(found) > 1:
        return "stop", None, "pasuje kilka dysków, podaj pełny WWID: " + ", ".join(d.wwid for d in found)
    return (None, found[0], "") if found else ("scan", None, "dysku nie widać w systemie")


def find_new(disks, conf):
    """Dyski widoczne w systemie, bez wpisu w konfiguracji, bez partycji i nieużywane."""
    return sorted((d for d in disks.values()
                   if d.paths and not conf.by_wwid(d.wwid) and not d.parts
                   and (not d.name or d.name.lower() == d.wwid or re.fullmatch(r"mpath[a-z]+", d.name))
                   and not usage(d)), key=lambda d: d.wwid)


def show_new(new, existing, listed):
    """Tabela nowych dysków do porównania ze zgłoszeniem. listed = WWID-y z listy użytkownika."""
    prefix_of = {}
    for prefix, arr in arrays_by_prefix(existing).items():
        for a in arr:
            prefix_of.setdefault(a, set()).add(prefix)
    section("WYKRYTE NOWE DYSKI (bez wpisu w multipath.conf, nieużywane)")
    if not new:
        info("nie widać żadnych nowych dysków")
        return
    print(f"  {'NUMER':<9} {'MACIERZ':<10} {'ROZMIAR':>9} {'ŚCIEŻKI':>7}  {'WWID':<34} ZAWARTOŚĆ")
    lines = []
    for d in new:
        prefix = "/".join(sorted(prefix_of.get(d.array, ()))) if d.array else ""
        num = f"00:{d.ldev}" if d.array else "-"
        state, why = emptiness(d.dev)
        print(f"  {num:<9} {(prefix + '_*') if prefix else 'nieznana':<10} {gib(d.size):>9} "
              f"{len(d.paths):>7}  {d.wwid:<34} {'pusty' if state == 'empty' else 'NIE PUSTY? ' + why}"
              f"{'' if not listed or d.wwid in listed else '  <- NIE MA NA LIŚCIE'}")
        if prefix:
            lines.append(f"{num} {prefix}_???")
    print()
    info(f"razem nowych: {len(new)}. Porównaj ze zgłoszeniem: liczbę, numery, macierz i rozmiar")
    if any(d.array not in prefix_of for d in new):
        warn("dyski z nieznanej macierzy mogą być lokalne albo z innego systemu - nie ruszaj ich "
             "bez potwierdzenia")
    if listed:
        extra = [d for d in new if d.wwid not in listed]
        if extra:
            warn(f"dysków spoza Twojej listy: {len(extra)} - wyjaśnij, czy zgłoszenie jest kompletne")
    elif lines:
        print("\n  Szkic dyski.txt - w miejsce ??? wpisz nazwy ze zgłoszenia:\n")
        for line in lines:
            print("    " + line)


def name_drift(existing, conf):
    """Dyski, których nazwę zmieniłoby samo przeładowanie multipathd."""
    res = []
    for d in existing:
        want = [e["alias"] for e in conf.by_wwid(d.wwid) if e["alias"]]
        if want and want[-1] != d.name:
            res.append(f"{d.name}: w konfiguracji ma alias '{want[-1]}'")
        elif not want and d.name.lower() != d.wwid and not re.fullmatch(r"mpath[a-z]+", d.name):
            res.append(f"{d.name}: brak aliasu w konfiguracji")
    return res


# ── Przegląd i konwencja ──────────────────────────────────────────────────────

def gib(n):
    return f"{n / 1024 ** 3:.1f}G"


def survey(disks, conf, skip):
    """Wypisuje istniejące dyski i zwraca wywnioskowaną konwencję."""
    section("JAK JEST TERAZ")
    rc, out = run("systemctl", "is-active", "multipathd")
    active = out.strip() == "active"
    if active:
        ok("multipathd działa")
    else:
        stop(f"multipathd nie działa (stan: {out.strip() or '?'})")
    if conf.exists:
        ok(f"{CONF}: aliasów w konfiguracji: {len(conf.entries)}")
    else:
        stop(f"brak lub pusty {CONF}")

    conv = dict(active=active, label=None, start=1, lvm=False, paths=None, use=Counter(),
                existing=[], drift=[], owner=None, labeled=False)
    labels, starts, types, npaths = Counter(), Counter(), Counter(), Counter()
    existing = conv["existing"] = [d for d in disks.values() if d.dm and d.wwid not in skip]
    owners = Counter()
    if not existing:
        warn("brak innych dysków multipath - nie ma wzorca do skopiowania")
        return conv

    print(f"\n  {'NAZWA':<20} {'LDEV':<6} {'ROZMIAR':>9} {'ŚCIEŻKI':>7}  {'TABLICA':<8} "
          f"{'PARTYCJE':<22} {'WŁAŚCICIEL':<14} UŻYCIE")
    single = 0
    for d in sorted(existing, key=lambda x: x.name):
        t = part_table(d.dev)
        parts = (t or {}).get("partitions", [])
        use = usage(d)
        own = owner(d)
        owners[own] += 1
        npaths[len(d.paths)] += 1
        conv["use"].update(use)
        if own not in ("root:disk", "?"):
            conv["use"]["właściciel " + own] += 1
        if len(parts) == 1:
            single += 1
            labels[t["label"]] += 1
            starts[parts[0]["start"] * t.get("sectorsize", 512)] += 1
            types[parts[0]["type"].lower()] += 1
        names = ",".join(n for _, n in d.parts.values()) or (f"{len(parts)} (niezmapowane)" if parts else "-")
        print(f"  {d.name:<20} {d.ldev:<6} {gib(d.size):>9} {len(d.paths):>7}  "
              f"{(t or {}).get('label', '-'):<8} {names:<22} {own:<14} {', '.join(sorted(use)) or '-'}")

    print()
    info("LDEV to końcówka WWID; porównaj kilka znanych dysków z listą od zespołu macierzy")
    for prefix, arr in sorted(arrays_by_prefix(existing).items()):
        info(f"aliasy '{prefix}_*': " + ", ".join(f"macierz {a}.... ({n} dysków)" for a, n in arr.items()))
        if len(arr) > 1:
            warn(f"przedrostek '{prefix}' występuje na kilku macierzach")
    if len({d.array for d in existing if d.array}) > 1:
        info("kilka macierzy: ten sam LDEV może istnieć na każdej, więc dysk dobieram też po "
             "przedrostku aliasu")
    conv["drift"] = name_drift(existing, conf)
    if conv["drift"]:
        stop("przeładowanie multipathd ZMIENIŁOBY nazwy działających dysków:")
        for line in conv["drift"]:
            print(f"            {line}")
    conv["paths"] = npaths.most_common(1)[0][0]
    info(f"typowa liczba ścieżek: {conv['paths']}")
    info(f"dyski z dokładnie 1 partycją: {single} z {len(existing)}")
    if labels:
        conv["label"] = labels.most_common(1)[0][0]
        start = starts.most_common(1)[0][0]
        ptype = types.most_common(1)[0][0]
        conv["lvm"] = ptype in LVM_TYPES
        if start % MIB == 0:
            conv["start"] = start // MIB
        else:
            warn(f"istniejące partycje startują od bajtu {start} (brak wyrównania); proponuję 1MiB")
        info(f"wzorzec partycji: tablica {conv['label']}, start {conv['start']}MiB, "
             f"typ {'Linux LVM' if conv['lvm'] else 'zwykły Linux' if ptype in LINUX_TYPES else ptype}")
        if len(labels) > 1 or len(starts) > 1 or len(types) > 1:
            warn("istniejące dyski NIE są jednolite - użyto najczęstszego wariantu, sprawdź tabelę")
        if not conv["lvm"] and ptype not in LINUX_TYPES:
            warn(f"nietypowy typ partycji {ptype} - proponowana komenda utworzy zwykły typ Linux")

    # Skąd biorą się uprawnienia (np. Oracle ASM)? Nowe dyski muszą dostać takie same.
    conv["owner"] = owners.most_common(1)[0][0]
    if conv["owner"] in ("root:disk", "?"):
        return conv
    info(f"typowy właściciel urządzeń: {conv['owner']} - nowe partycje muszą mieć taki sam")
    labels = [x for x in map(asm_label, existing) if x is not None]
    if labels:
        named = sum(1 for x in labels if x)
        info(f"dyski ASM: {len(labels)}, z etykietą ASMLib/AFD w nagłówku: {named}")
        conv["labeled"] = named > 0
        if named:
            info("dyski są etykietowane, więc nowe też trzeba będzie oetykietować - to krok "
                 "administratora Oracle")
    hits = permission_sources(*conv["owner"].split(":"))
    for f, line in hits[:12]:
        info(f"uprawnienia? {f}:")
        print(f"            {line[:200]}")
    if len(hits) > 12:
        info(f"... i {len(hits) - 12} kolejnych wpisów")
    if hits and conv["labeled"] and all("/oracleasm" in f for f, _ in hits):
        info("uprawnieniami zajmuje się ASMLib po oetykietowaniu dysku - reguł udev nie dopisuj")
    elif hits:
        info("sprawdź, czy powyższe obejmie nowe aliasy, czy trzeba coś dopisać")
    else:
        warn("nie wiem, co nadaje tego właściciela dyskom - ustal to przed dodaniem nowych")
        info("pliki w /etc/udev/rules.d: " + (", ".join(ls("/etc/udev/rules.d")) or "brak"))
    return conv


# ── Analiza nowych dysków ─────────────────────────────────────────────────────

def classify(ident, alias, err, d, note, dm_names, conf, conv):
    """Zwraca (stan, Disk|None). Stany: stop, scan, conf, reload, part, probe, done."""
    print(f"\n  {col('1', alias)}  ({ident})")
    if err == "stop":
        stop(note)
        return "stop", None
    if err == "scan":
        info(note)
        if ":" in ident and not conv["existing"]:
            warn("brak wzorca: LDEV umiem przełożyć na WWID tylko dla macierzy Hitachi/HPE XP; "
                 "przy innej macierzy podaj pełny WWID")
        return "scan", None

    print(f"          WWID    {d.wwid}\n          rozmiar {gib(d.size)}   "
          f"ścieżki {len(d.paths)} ({' '.join(d.paths)})   mapa: {d.name or 'brak'}")

    use = usage(d)
    if use:
        stop(f"dysk jest już UŻYWANY: {', '.join(sorted(use))}. Nic nie proponuję.")
        return "stop", d
    other = [e for e in conf.by_alias(alias) if e["wwid"] != d.wwid]
    if other:
        stop(f"alias '{alias}' ma już inny WWID: {other[0]['file']}:{other[0]['line']}")
        return "stop", d
    if alias in dm_names and alias != d.name:
        stop(f"/dev/mapper/{alias} już istnieje i to inne urządzenie")
        return "stop", d
    mine = conf.by_wwid(d.wwid)
    if any(e["alias"] != alias for e in mine):
        e = next(e for e in mine if e["alias"] != alias)
        stop(f"ten WWID ma już alias '{e['alias']}' w {e['file']}:{e['line']} - "
             "wyjaśnij to, zanim cokolwiek zmienisz")
        return "stop", d
    if not mine:
        info("brak wpisu w multipath.conf")
        return "conf", d
    if d.name != alias:
        info("wpis w multipath.conf jest, ale aktywna mapa nie ma jeszcze tej nazwy")
        return "reload", d
    ok("alias aktywny")

    t = part_table(d.dev)
    parts = (t or {}).get("partitions", [])
    if len(parts) == 1:
        end = (parts[0]["start"] + parts[0]["size"]) * t.get("sectorsize", 512)
        if d.size - end > 16 * MIB:
            warn(f"partycja nie zajmuje całego dysku (wolne na końcu: {gib(d.size - end)})")
        if d.parts:
            ok(f"partycja widoczna: /dev/mapper/{d.parts[min(d.parts)][1]}")
            own = owner(d)
            if conv["labeled"] and own == "root:disk":
                info(f"właściciel {own} - normalne przed etykietowaniem. Przekaż administratorowi "
                     f"Oracle: /dev/mapper/{d.parts[min(d.parts)][1]}")
            elif conv["owner"] and own != conv["owner"]:
                warn(f"właściciel to {own}, a w pozostałych dyskach {conv['owner']} - brakuje "
                     "uprawnień, nie oddawaj jeszcze dysku")
            elif conv["owner"]:
                ok(f"właściciel {own}, jak w pozostałych dyskach")
            return "done", d
        info("partycja jest na dysku, ale system jeszcze jej nie widzi")
        return "probe", d
    if parts:
        stop(f"na dysku jest już {len(parts)} partycji - to nie wygląda na nowy dysk")
        return "stop", d
    state, why = emptiness(d.dev)
    if state != "empty":
        stop(f"nie potwierdzono, że dysk jest pusty ({why}). Nie proponuję partycjonowania.")
        return "stop", d
    ok(f"dysk pusty ({why})")
    return "part", d


# ── Propozycje komend ─────────────────────────────────────────────────────────

def plan_scan():
    section("KROK 1: PRZESKANOWANIE")
    fc = ls("/sys/class/fc_host")
    hosts = fc
    if fc:
        for h in fc:
            info(f"{h}: FC, port {read(f'/sys/class/fc_host/{h}/port_state') or '?'}, "
                 f"WWPN {read(f'/sys/class/fc_host/{h}/port_name') or '?'}")
    elif ls("/sys/class/iscsi_host"):
        cmd("iscsiadm -m session --rescan")
        return
    else:
        warn("brak kart FC - skan wszystkich hostów SCSI")
        hosts = ls("/sys/class/scsi_host")
    print("  Skan tylko dodaje nowe LUN-y, istniejących nie rusza:")
    for h in hosts:
        cmd(f"echo '- - -' > /sys/class/scsi_host/{h}/scan")
    cmd("udevadm settle")
    print("  Jeśli dysku nadal nie ma: zespół macierzy/SAN sprawdza mapowanie na powyższe WWPN.")


def plan_conf(todo, conf, disks):
    section(f"KROK 2: ALIASY W {CONF}")
    if not conf.exists:
        stop(f"najpierw potrzebny jest {CONF} (mpathconf --enable). To zmiana dla całej "
             "maszyny, uzgodnij ją osobno.")
        return False
    cmd(f"cp -p {CONF} {CONF}.bak.$(date +%Y%m%d_%H%M%S)")
    # atrybuty (np. path_grouping_policy) wspólne dla wszystkich istniejących wpisów
    ents = conf.entries
    common = {k: v for k, v in ents[0]["extra"].items()
              if all(e["extra"].get(k) == v for e in ents)} if ents else {}
    block = []
    for d, alias in todo:
        block += ["    multipath {", f"        wwid   {d.wwid}", f"        alias  {alias}"]
        block += [f'        {k} "{v}"' for k, v in common.items()]
        block += ["    }"]
    exc = [d for d, _ in todo if conf.exc_wwids and d.wwid not in conf.exc_wwids]
    if conf.multipaths_end:
        n = conf.multipaths_end
        print(f"  Wklej WEWNĄTRZ sekcji multipaths, przed zamykającym '}}' w linii {n}:")
        cmd(f"vi +{n} {CONF}")
    else:
        print(f"  Sekcji multipaths nie ma w {CONF} - dopisz na końcu pliku:")
        cmd(f"vi + {CONF}")
        block = ["multipaths {"] + block + ["}"]
    print()
    print("\n".join(block))
    print()
    if exc:
        warn(f"ta maszyna dopuszcza dyski przez blacklist_exceptions (zamknięcie sekcji: linia "
             f"{conf.exc_end or 'w conf.d'}). Jeśli stare dyski są tam po WWID, dopisz też:")
        for d in exc:
            print(f'    wwid "{d.wwid}"')
    print("  Kontrola po edycji (nie może wypisać błędów ani ostrzeżeń):")
    cmd("multipath -t > /dev/null")
    return True


def plan_reload(todo, active, drift):
    section("KROK 3: PRZEŁADOWANIE MULTIPATHD")
    if not active:
        stop("multipathd nie działa - najpierw wyjaśnij dlaczego (systemctl status multipathd)")
        return
    if drift:
        stop("nie proponuję przeładowania: zmieniłoby nazwy działających dysków (lista na górze)")
        return
    print("  Najpierw jedna maszyna, sprawdzenie, dopiero potem druga.")
    wwids = read("/etc/multipath/wwids")
    for d, _ in todo:
        if not d.dm and f"/{d.wwid}/" not in wwids:
            cmd(f"multipath -a /dev/{d.paths[0]}")
    cmd("systemctl reload multipathd")
    for _, alias in todo:
        cmd(f"multipath -ll {alias}")
    print("  Reload, nie restart; nie używaj 'multipath -F' (usuwa nieużywane mapy).")
    print("  Gdy mapa nie powstała, powód pokaże (dry-run, nic nie zmienia):")
    d = todo[0][0]
    cmd(f"multipath -d -v3 /dev/{d.paths[0]} 2>&1 | grep -iE 'blacklist|wwid|{d.paths[0]}'")


def plan_part(todo, conv, node):
    section("KROK 4: PARTYCJA (JEDYNY KROK, KTÓRY PISZE PO DYSKU)")
    if node == 2:
        info("dyski są puste. Partycję tworzy WĘZEŁ 1; potem uruchom skrypt tutaj ponownie "
             "- zaproponuje partprobe")
        return
    if node is None:
        warn("wspólne LUN-y partycjonuje się TYLKO NA JEDNEJ maszynie. Uruchom skrypt z --node 1 "
             "na jednej i --node 2 na drugiej; komendy pokażę dopiero z --node 1")
        return
    warn("wykonaj tylko tutaj, na węźle 1. Najpierw sprawdź, że na węźle 2 te same aliasy mają "
         "te same WWID, i że rozmiary zgadzają się ze zleceniem")
    for d, alias in todo:
        label = {"dos": "msdos", "gpt": "gpt"}.get(conv["label"], "gpt")
        sector = int(read(f"/sys/block/{d.kname}/queue/logical_block_size") or 512)
        if label == "msdos" and d.size > 2 ** 32 * sector:
            warn(f"{alias}: za duży na msdos - używam gpt")
            label = "gpt"
        dev = f"/dev/mapper/{alias}"
        lvm = " set 1 lvm on" if conv["lvm"] else ""
        print(f"\n  {alias} ({gib(d.size)}, {d.wwid}) - ruszy tylko, gdy dysk nadal nie ma sygnatur:")
        cmd(f"sig=$(wipefs -n {dev}) && [ -z \"$sig\" ] && parted -s -a optimal {dev} "
            f"mklabel {label} mkpart primary {conv['start']}MiB 100%{lvm}")
        cmd(f"partprobe {dev}")
        cmd(f"parted -s {dev} unit MiB print free")
        cmd(f"lsblk {dev}")


def plan_probe(todo):
    section("KROK 5: PARTPROBE")
    print("  Zawsze z nazwą urządzenia (samo 'partprobe' dotyka wszystkich dysków):")
    for _, alias in todo:
        cmd(f"partprobe /dev/mapper/{alias}")
    cmd("udevadm settle")
    for _, alias in todo:
        cmd(f"lsblk /dev/mapper/{alias}")
    print("  Jeśli partycja nadal się nie pojawia:")
    for _, alias in todo:
        cmd(f"kpartx -a -v /dev/mapper/{alias}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pary", nargs="*", metavar="LDEV ALIAS", help="pary: 00:10:21 dane_01 ...")
    ap.add_argument("-f", "--file", help="plik z listą dysków")
    ap.add_argument("--node", type=int, choices=(1, 2),
                    help="1 = ta maszyna tworzy partycje, 2 = druga maszyna z tymi samymi LUN-ami")
    args = ap.parse_args()
    targets = parse_targets(args, ap)
    if os.geteuid() != 0:
        sys.exit("Uruchom jako root - bez tego nie odczytam multipath.conf ani dysków. "
                 "Skrypt niczego nie zmienia.")

    print(col("1", f"rhel-multipath-helper @ {os.uname().nodename} - TYLKO ODCZYT, komendy wykonujesz sam"))
    disks, dm_names = scan_disks()
    conf = Conf()
    aliases = {a for _, a in targets}
    skip = {d.wwid for i, _ in targets for d in match(i, disks)
            if d.name in aliases or not conf.by_wwid(d.wwid)
            or any(e["alias"] in aliases for e in conf.by_wwid(d.wwid))}
    new = find_new(disks, conf)
    conv = survey(disks, conf, skip | {d.wwid for d in new})
    if not targets:
        show_new(new, conv["existing"], set())
        if not new:
            plan_scan()
            print("\nPo skanie uruchom skrypt ponownie - pokaże wykryte dyski do porównania.")
        else:
            print("\nPo porównaniu: --node 1 -f dyski.txt (druga maszyna: --node 2). Pomoc: -h")
        return

    section("NOWE DYSKI")
    groups, rows = {}, []
    picked = [(i, a, *resolve(i, a, disks, conv["existing"])) for i, a in targets]
    if new:
        show_new(new, conv["existing"], {p[3].wwid for p in picked if p[3]} or {"-"})
        section("DYSKI Z LISTY")
    times = Counter(p[3].wwid for p in picked if p[3])
    for ident, alias, err, d, note in picked:
        if d and times[d.wwid] > 1:
            err, note = "stop", f"kilka aliasów z listy wskazuje ten sam dysk {d.wwid}"
        state, d = classify(ident, alias, err, d, note, dm_names, conf, conv)
        groups.setdefault(state, []).append((d, alias))
        if d:
            rows.append((alias, d))
            if conv["paths"] and len(d.paths) < conv["paths"]:
                warn(f"mniej ścieżek ({len(d.paths)}) niż w innych dyskach ({conv['paths']}) - "
                     "sprawdź zoning/mapowanie")

    if rows:
        section("PORÓWNAJ Z DRUGĄ MASZYNĄ (WWID i rozmiar muszą być identyczne)")
        for alias, d in rows:
            print(f"  {alias:<20} {d.wwid}  {d.size} B")

    if "scan" in groups:
        plan_scan()
    if "conf" in groups:
        if plan_conf(groups["conf"], conf, disks):
            plan_reload(groups["conf"] + groups.get("reload", []), conv["active"], conv["drift"])
    elif "reload" in groups:
        plan_reload(groups["reload"], conv["active"], conv["drift"])
    if "part" in groups:
        plan_part(groups["part"], conv, args.node)
    if "probe" in groups:
        plan_probe(groups["probe"])

    section("CO DALEJ")
    if "stop" in groups:
        stop("wyjaśnij najpierw: " + ", ".join(a for _, a in groups["stop"]))
    if set(groups) == {"done"}:
        ok("na tej maszynie wszystko gotowe. Uruchom skrypt także na drugiej")
        info("jeśli multipath.conf jest w initramfs (lsinitrd -f etc/multipath.conf coś wypisze), "
             "odśwież go w oknie serwisowym: dracut -f")
        if conv["use"]:
            info("istniejące dyski są używane tak: " +
                 ", ".join(f"{k} x{n}" for k, n in conv["use"].most_common()))
        if conv["use"].get("LVM") and not conv["labeled"]:
            info("RHEL 9: przy wspólnym LVM drugi węzeł może wymagać lvmdevices --adddev")
    elif set(groups) != {"stop"}:
        print("  Wykonaj powyższe komendy po kolei i uruchom skrypt ponownie - pokaże kolejny krok.")


if __name__ == "__main__":
    main()
