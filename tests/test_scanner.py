#!/usr/bin/env python3
"""Two-way proof for the scanner: every rule fires on the vulnerable snippet and
stays silent on the fixed one."""
import os
import sys
import textwrap

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from appsec_gates.catalogue import GUARDS  # noqa: E402
from appsec_gates.scanner import RULES, scan_source  # noqa: E402

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


# rule -> (vulnerable, fixed)
CASES = {
    "AG001": ("import yaml\ncfg = yaml.load(data)\n",
              "import yaml\ncfg = yaml.load(data, Loader=yaml.SafeLoader)\n"),
    "AG002": ("import pickle\nobj = pickle.loads(body)\n",
              "import json\nobj = json.loads(body)\n"),
    "AG003": ("import requests\nrequests.get(url, verify=False)\n",
              "import requests\nrequests.get(url, timeout=5)\n"),
    "AG004": ("import subprocess\nsubprocess.run(f'ping -c1 {host}', shell=True)\n",
              "import subprocess\nsubprocess.run(['ping', '-c1', host])\n"),
    "AG005": ("def calc(expr):\n    return eval(expr)\n",
              "import ast\ndef calc(expr):\n    return ast.literal_eval(expr)\n"),
    "AG006": ("import random\nreset_token = ''.join(random.choice(ALPHA) for _ in range(16))\n",
              "import secrets\nreset_token = secrets.token_urlsafe(16)\n"),
    "AG007": ("import jwt\nclaims = jwt.decode(tok, key)\n",
              "import jwt\nclaims = jwt.decode(tok, key, algorithms=['RS256'], audience='api')\n"),
    "AG008": ("from lxml import etree\np = etree.XMLParser(resolve_entities=True)\n",
              "from lxml import etree\np = etree.XMLParser(resolve_entities=False, no_network=True)\n"),
    "AG009": ("import xml.etree.ElementTree as ET\nroot = ET.fromstring(body)\n",
              "import defusedxml.ElementTree as ET\nroot = ET.fromstring(body)\n"),
    "AG010": ("import tarfile\nwith tarfile.open(p) as t:\n    t.extractall(dest)\n",
              "import tarfile\nwith tarfile.open(p) as t:\n    t.extractall(dest, filter='data')\n"),
    "AG011": ("from jinja2 import Environment\nenv = Environment(loader=loader)\n",
              "from jinja2 import Environment, select_autoescape\nenv = Environment(loader=loader, autoescape=select_autoescape())\n"),
    "AG012": ("from flask import render_template_string, request\n"
              "def hi():\n    return render_template_string('Hi ' + request.args['n'])\n",
              "from flask import render_template_string, request\n"
              "def hi():\n    return render_template_string('Hi {{ n }}', n=request.args['n'])\n"),
    "AG013": ("def get(cur, uid):\n    q = f'SELECT * FROM users WHERE id = {uid}'\n    cur.execute(q)\n",
              "def get(cur, uid):\n    cur.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"),
    "AG014": ("def ok(sent, expected_signature):\n    return sent == expected_signature\n",
              "import hmac\ndef ok(sent, expected_signature):\n    return hmac.compare_digest(sent, expected_signature)\n"),
    "AG015": ("import uuid\nsession = str(uuid.uuid1())\n",
              "import uuid\nsession = str(uuid.uuid4())\n"),
    "AG016": ("from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_ECB)\n",
              "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_GCM)\n"),
    "AG017": ("import hashlib\nh = hashlib.sha256(password.encode()).hexdigest()\n",
              "from argon2 import PasswordHasher\nh = PasswordHasher().hash(password)\n"),
    "AG018": ("app.run(host='0.0.0.0', debug=True)\n",
              "app.run(host='0.0.0.0')\n"),
    "AG019": ("from flask import redirect, request\ndef go():\n    return redirect(request.args.get('next'))\n",
              "from flask import redirect, url_for\ndef go():\n    return redirect(url_for('home'))\n"),
    "AG020": ("import requests\nfrom flask import request\ndef fetch():\n    return requests.get(request.args['url']).text\n",
              "import requests\ndef fetch():\n    return requests.get('https://api.example.com/v1/status').text\n"),
    "AG021": ("import os\nfrom flask import request\ndef dl():\n    return open(os.path.join(ROOT, request.args['f'])).read()\n",
              "from flask import request, send_from_directory\ndef dl():\n    return send_from_directory(ROOT, request.args['f'])\n"),
    "AG022": ("resp.set_cookie('sid', sid, domain='.example.com', secure=True, httponly=True)\n",
              "resp.set_cookie('sid', sid, secure=True, httponly=True, samesite='Lax')\n"),
    "AG023": ("import jwt\nt = jwt.encode(claims, 'changeme', algorithm='HS256')\n",
              "import jwt, os\nt = jwt.encode(claims, os.environ['JWT_KEY'], algorithm='HS256')\n"),
    "AG024": ("from lxml import etree\nrows = doc.xpath(f\"//user[name='{name}']\")\n",
              "from lxml import etree\nrows = doc.xpath('//user[name=$n]', n=name)\n"),
    "AG025": ("import ldap3\nconn.search('dc=x', f'(uid={user})')\n",
              "import ldap3\nfrom ldap3.utils.conv import escape_filter_chars\nconn.search('dc=x', '(uid=%s)' % escape_filter_chars(user))\n"),
    "AG026": ("ok = True  # \u202e } \u2066if admin\u2069 \u2066 {\n",
              "ok = True  # plain comment\n"),
    "AG027": ("import logging\nlogging.info('login %s %s', user, password)\n",
              "import logging\nlogging.info('login %s', user)\n"),
    "AG028": ("from flask import request\ndef find():\n    return db.users.find_one(request.get_json())\n",
              "from flask import request\ndef find():\n    return db.users.find_one({'name': str(request.get_json()['name'])})\n"),
    "AG029": ("import os\nos.chmod(path, 0o777)\n",
              "import os\nos.chmod(path, 0o600)\n"),
    "AG030": ("from flask import request\nip = request.headers.get('X-Forwarded-For')\n",
              "from flask import request\nip = request.remote_addr\n"),
}

print("scanner: every rule fires on the bug and stays silent on the fix")
check("every rule has a case", set(CASES) == set(RULES), str(set(RULES) ^ set(CASES)))
check("every rule names a real guard", all(r.guard in GUARDS for r in RULES.values()))

for rid, (bad, good) in sorted(CASES.items()):
    hits = [f.rule for f in scan_source(textwrap.dedent(bad), "case.py")]
    check(f"{rid} fires on the vulnerable snippet", rid in hits, f"got {hits}")
    quiet = [f.rule for f in scan_source(textwrap.dedent(good), "case.py")]
    check(f"{rid} silent on the fixed snippet", not quiet, f"got {quiet}")

hits = [f.rule for f in scan_source("import tarfile\ntarfile.open(p).extractall(d, filter='fully_trusted')\n", "t.py")]
check("AG010 fires on filter='fully_trusted'", "AG010" in hits, f"got {hits}")

# The guards keep their unsafe half for the proofs; the scanner must keep finding it.
EXPECTED_IN_GUARDS = {
    "attest": "AG003", "axis": "AG024", "bellows": "AG009", "bind": "AG013", "cartouche": "AG008",
    "cleave": "AG004", "consign": "AG023", "decant": "AG001", "distil": "AG025", "escapement": "AG012",
    "golem": "AG002", "holdfast": "AG010", "inert": "AG012", "lacquer": "AG011", "lapse": "AG023",
    "mint": "AG015", "obscura": "AG016", "ordinal": "AG013", "pinion": "AG007", "prehash": "AG017",
    "reckon": "AG005", "reveal": "AG026", "sortie": "AG013", "winnow": "AG017",
}
print("scanner finds the deliberately unsafe half of the guards")
guard_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "appsec_gates", "guards")
for guard, rid in sorted(EXPECTED_IN_GUARDS.items()):
    with open(os.path.join(guard_dir, guard + ".py"), encoding="utf-8") as fh:
        rules = {f.rule for f in scan_source(fh.read(), guard + ".py")}
    check(f"{rid} flags the unsafe path in {guard}", rid in rules, f"got {sorted(rules)}")

print("suppressions")
src = "import pickle\nobj = pickle.loads(b)  # gates: ignore[AG002]\n"
check("targeted ignore suppresses its rule", not scan_source(src, "s.py"))
src = "import pickle\nobj = pickle.loads(b)  # gates: ignore[AG001]\n"
check("ignore for another rule does not", [f.rule for f in scan_source(src, "s.py")] == ["AG002"])
check("unparseable file does not crash", scan_source("def (:\n", "bad.py") == [])

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
