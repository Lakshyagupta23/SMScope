import urllib.request
import json

base_url = "http://localhost:8000"


def request(path, method="GET"):
    req = urllib.request.Request(base_url + path, method=method)
    with urllib.request.urlopen(req) as response:
        data = json.loads(response.read().decode())
        print(f"[{method} {path}] -> {response.status}")
        print(json.dumps(data, indent=2)[:200] + "...\n")
        return data


if __name__ == "__main__":
    for ep in ("/api/health", "/api/sessions/history?limit=10"):
        try:
            request(ep)
        except Exception as e:
            print(f"[{ep}] -> ERROR: {e}\n")
    try:
        demo = request("/api/pcap/demo", method="POST")
        analysis_id = demo.get("analysis_id")
        if analysis_id:
            request(f"/api/report/json?analysis_id={analysis_id}")
    except Exception as e:
        print(f"[demo/report] -> ERROR: {e}\n")
