"""Throwaway spike driver (ALL-474): one real browser through the stand-in
workspace. Prints a JSON result. Not for merge."""

import argparse
import glob
import json
import os
import ssl
import tempfile
import time
import traceback
import urllib.request

from selenium import webdriver
from selenium.webdriver.common.action_chains import ActionChains
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys

STANDIN = "https://ws-standin.localhost:8443"
CTX = ssl._create_unverified_context()


def api(path):
    with urllib.request.urlopen(STANDIN + path, context=CTX, timeout=30) as r:
        return json.loads(r.read() or b"{}")


def make_driver(kind, dl):
    if kind.startswith("chrome"):
        o = webdriver.ChromeOptions()
        o.add_argument("--user-data-dir=" + tempfile.mkdtemp(prefix="spike-chrome-"))
        o.add_argument("--no-first-run")
        prefs = {"download.default_directory": dl, "download.prompt_for_download": False}
        if kind == "chrome-3pc-blocked":
            prefs["profile.cookie_controls_mode"] = 1
            prefs["profile.block_third_party_cookies"] = True
        o.add_experimental_option("prefs", prefs)
        return webdriver.Chrome(options=o)
    if kind.startswith("firefox"):
        o = webdriver.FirefoxOptions()
        o.binary_location = "$SCRATCH/firefox/Firefox.app/Contents/MacOS/firefox"
        o.set_preference("security.enterprise_roots.enabled", True)
        o.set_preference("browser.download.folderList", 2)
        o.set_preference("browser.download.dir", dl)
        o.set_preference("browser.download.useDownloadDir", True)
        o.set_preference("browser.helperApps.neverAsk.saveToDisk", "text/plain")
        if kind == "firefox-strict":
            o.set_preference("browser.contentblocking.category", "strict")
        return webdriver.Firefox(options=o)
    if kind == "safari":
        return webdriver.Safari()
    raise SystemExit("unknown browser " + kind)


def wait(fn, timeout, step=0.5):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(step)
    return None


def events(d):
    d.switch_to.default_content()
    return d.execute_script("return window.spike.events")


def new_events(d, since, kinds, timeout):
    def f():
        es = events(d)[since:]
        return [e for e in es if e["kind"] in kinds] or None
    return wait(f, timeout) or []


FRAME_STATE_JS = """
const t = document.body ? document.body.innerText : '';
if (t.includes('tool_access_denied')) return 'denied';
if (document.querySelector('.cm-editor')) return 'marimo-editor';
return '';
"""


def frame_state(d, timeout):
    d.switch_to.default_content()
    d.switch_to.frame("tool")
    st = wait(lambda: d.execute_script(FRAME_STATE_JS), timeout)
    return st or ("other: " + d.execute_script("return location.pathname + ' ' + document.title + ' ' + (document.body ? document.body.innerText.slice(0,200) : '')"))


def shot(d, out, name):
    try:
        d.save_screenshot(os.path.join(out, name + ".png"))
    except Exception:  # noqa: BLE001
        pass


def redact(u):
    return u.split("?")[0] + ("?…" if "?" in u else "")


PROBE_JS = r"""
const b = document.createElement('button');
b.id = 'spike-probe'; b.textContent = 'spike probe';
b.style = 'position:fixed;top:4px;right:4px;z-index:2147483647;padding:6px;background:#fde68a';
const inp = document.createElement('input');
inp.type = 'file'; inp.id = 'spike-file';
inp.style = 'position:fixed;top:40px;right:4px;z-index:2147483647';
inp.onchange = () => { window.__spikeFile = inp.files.length ? inp.files[0].name : 'none'; };
b.onclick = async () => {
  const r = {}; window.__spike = r;
  const pp = document.permissionsPolicy || document.featurePolicy;
  r.permissionsPolicy = pp ? ['clipboard-write','clipboard-read','fullscreen'].map(f => f + '=' + pp.allowsFeature(f)).join(',') : 'n/a';
  try { await navigator.clipboard.writeText('spike-clip'); r.clipboardWrite = 'ok'; }
  catch (e) { r.clipboardWrite = 'error ' + e.name + ': ' + e.message; }
  try {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob(['spike'], {type: 'text/plain'}));
    a.download = 'allodium-spike-' + Date.now() + '.txt'; r.downloadName = a.download;
    document.body.appendChild(a); a.click(); r.download = 'clicked';
  } catch (e) { r.download = 'error ' + e; }
  try { const w = window.open('https://ws-standin.localhost:8443/opened-from-frame', '_blank'); r.windowOpen = w ? 'opened' : 'null (blocked)'; }
  catch (e) { r.windowOpen = 'error ' + e; }
  r.done = true;
};
document.body.appendChild(b); document.body.appendChild(inp);
return true;
"""


def run(kind, out):
    os.makedirs(out, exist_ok=True)
    dl = os.path.join(out, "downloads")
    os.makedirs(dl, exist_ok=True)
    res = {"browser": kind}
    info = api("/api/info")
    tool = info["toolOrigin"]
    d = make_driver(kind, dl)
    try:
        caps = d.capabilities
        res["version"] = f"{caps.get('browserName')} {caps.get('browserVersion')}"
        res["platform"] = caps.get("platformName")
        d.set_window_size(1400, 1000)
        d.get(STANDIN + "/")
        wait(lambda: d.execute_script("return !!window.spike"), 20)
        main = d.current_window_handle

        # 1. Kernel sign-in in a top-level popup.
        n = len(events(d))
        d.find_element(By.ID, "kernel-popup").click()
        popup = wait(lambda: [h for h in d.window_handles if h != main] or None, 15)
        res["popupOpened"] = bool(popup)
        if popup:
            d.switch_to.window(popup[0])
            seen = []

            def at_login_or_tool():
                u = d.current_url
                if not seen or seen[-1] != redact(u):
                    seen.append(redact(u))
                if d.find_elements(By.ID, "username") or u.startswith(tool):
                    return u
                return None
            wait(at_login_or_tool, 45)
            if d.find_elements(By.ID, "username"):
                shot(d, out, "1-keycloak-in-popup")
                d.find_element(By.ID, "username").send_keys(info["email"])
                d.find_element(By.ID, "password").send_keys(info["password"])
                d.find_element(By.ID, "kc-login").click()
            wait(lambda: at_login_or_tool() if d.current_url.startswith(tool) else None, 60)
            res["popupUrls"] = seen
            res["popupFinalUrl"] = redact(d.current_url)
            shot(d, out, "2-popup-final")
            d.switch_to.window(main)
        k = new_events(d, n, {"kernel-signed-in"}, 60)
        res["kernelSignedIn"] = bool(k)
        res["kernelStatus"] = api("/api/kernel")
        if popup:
            d.switch_to.window(popup[0])
            d.close()
            d.switch_to.window(main)
        time.sleep(1.5)
        res["popupEvents"] = [e["kind"] for e in events(d)[n:]]

        # 2. The tool in a cross-site frame, signed in with a fresh code.
        n = len(events(d))
        d.find_element(By.ID, "frame").click()
        es = new_events(d, n, {"frame-load", "frame-message"}, 45)
        time.sleep(1)
        res["frameState"] = frame_state(d, 60)
        res["frameEvents"] = [{k: v for k, v in e.items() if k != "t"} for e in events(d)[n:]]
        shot(d, out, "3-framed-tool")
        d.switch_to.default_content()
        if kind.startswith("chrome"):
            try:
                cs = d.execute_cdp_cmd("Storage.getCookies", {})["cookies"]
                res["cookiesStored"] = [
                    {"domain": c["domain"], "sameSite": c.get("sameSite"), "partitionKey": c.get("partitionKey"),
                     "secure": c["secure"], "httpOnly": c["httpOnly"]}
                    for c in cs if c["name"] == "__Host-allodium-tool"]
            except Exception as e:  # noqa: BLE001
                res["cookiesStored"] = "error " + str(e)

        if res["frameState"] == "marimo-editor":
            # 3. marimo's websocket: run a cell with the keyboard.
            d.switch_to.frame("tool")
            try:
                ed = wait(lambda: d.find_elements(By.CSS_SELECTOR, ".cm-content"), 30)
                ed[0].click()
                ed[0].send_keys("6*7")
                ActionChains(d).key_down(Keys.SHIFT).send_keys(Keys.ENTER).key_up(Keys.SHIFT).perform()
                ok = wait(lambda: "42" in d.execute_script("return document.body.innerText"), 45)
                res["cellRanViaWebsocket"] = bool(ok)
            except Exception as e:  # noqa: BLE001
                res["cellRanViaWebsocket"] = "error " + str(e)[:200]
            shot(d, out, "4-cell-ran")

            # 4. What else the frame allows, probed from inside marimo's page.
            try:
                d.execute_script(PROBE_JS)
                handles = set(d.window_handles)
                d.find_element(By.ID, "spike-probe").click()
                probe = wait(lambda: d.execute_script("return window.__spike && window.__spike.done ? window.__spike : null"), 15)
                res["probe"] = probe
                time.sleep(3)
                if probe and probe.get("downloadName"):
                    name = probe["downloadName"]
                    hit = glob.glob(os.path.join(dl, name)) or glob.glob(os.path.expanduser("~/Downloads/" + name))
                    res["downloadLanded"] = bool(hit)
                    for f in hit:
                        if f.startswith(os.path.expanduser("~/Downloads/")):
                            os.remove(f)
                extra = [h for h in d.window_handles if h not in handles]
                res["windowOpenNewHandle"] = bool(extra)
                for h in extra:
                    d.switch_to.window(h)
                    d.close()
                d.switch_to.window(main)
                d.switch_to.frame("tool")
                try:
                    f = os.path.join(out, "upload.txt")
                    open(f, "w").write("spike")
                    d.find_element(By.ID, "spike-file").send_keys(f)
                    res["fileInput"] = wait(lambda: d.execute_script("return window.__spikeFile"), 5)
                except Exception as e:  # noqa: BLE001
                    res["fileInput"] = "driver error " + str(e)[:160]
            except Exception as e:  # noqa: BLE001
                res["probe"] = "error " + str(e)[:200]
            d.switch_to.default_content()

            # 5. A later navigation of the frame with no code rides the cookie.
            n = len(events(d))
            d.find_element(By.ID, "frame-resume").click()
            new_events(d, n, {"frame-load", "frame-message"}, 30)
            time.sleep(1)
            res["reframeWithoutCode"] = frame_state(d, 45)
            d.switch_to.default_content()

        # 6. Detecting a frame with no session: a spent code is refused.
        n = len(events(d))
        d.find_element(By.ID, "frame-badcode").click()
        es = new_events(d, n, {"frame-message"}, 15)
        time.sleep(1.5)
        res["noSessionDetect"] = [{k: v for k, v in e.items() if k != "t"} for e in events(d)[n:]]
        shot(d, out, "5-no-session")

        # 7. Storage Access API, when the framed sign-in kept no session.
        if res["frameState"] == "denied" or kind == "safari":
            d.switch_to.frame("tool")
            try:
                n2 = len(d.execute_script("return window.top === window ? [] : []"))  # noqa: F841
                d.find_element(By.ID, "sa").click()
                time.sleep(4)
                res["storageAccess"] = d.execute_script("return document.getElementById('out').textContent")
                shot(d, out, "6-storage-access")
            except Exception as e:  # noqa: BLE001
                res["storageAccess"] = "error " + str(e)[:200]
            d.switch_to.default_content()
            res["storageAccessEvents"] = [e for e in events(d) if e["kind"] == "frame-message" and e.get("kind") ]

        res["allEvents"] = events(d)
    except Exception:  # noqa: BLE001
        res["error"] = traceback.format_exc()[-1500:]
        shot(d, out, "error")
    finally:
        try:
            d.quit()
        except Exception:  # noqa: BLE001
            pass
    return res


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--browser", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--quit", action="store_true")
    a = p.parse_args()
    r = run(a.browser, a.out)
    with open(os.path.join(a.out, "result.json"), "w") as f:
        json.dump(r, f, indent=2)
    print(json.dumps({k: v for k, v in r.items() if k != "allEvents"}, indent=2))
