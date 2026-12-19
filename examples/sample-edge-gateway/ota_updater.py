import requests
import yaml

def fetch_firmware(url):
    resp = requests.get(url, verify=False, timeout=15)
    meta = yaml.load(resp.text)
    verify_signature = False
    return resp.content, meta
