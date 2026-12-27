"""Read only structural directives and public endpoint names from standard Nginx sites."""

import re
import shlex
from pathlib import Path

from . import nginx_routes

# Fixed script. Never interpolate profile or server data into it.
_READER = Path(__file__).with_name("nginx_reader.py").read_text(encoding="utf8")
SITES = (
    "if command -v python3 >/dev/null 2>&1; then exec python3 -IBS -c "
    + shlex.quote(_READER)
    + "; fi\n"
    + r"""
set -- /etc/nginx/nginx.conf
if [ -r "$1" ]; then
    # Report only fixed include identifiers. Comments must never select extra sites.
    includes=$(awk '
    {
        sub(/#.*/, "")
        gsub(/[{};]/," & ")
        for(i=1;i<=NF;i++){
            if($i==";" || $i=="{" || $i=="}"){
                if(k=="include" && $i==";"){
                    sub(/^\/etc\/nginx\//,"",path)
                    if(path=="conf.d/*.conf") print "conf"
                    if(path=="sites-enabled/*") print "sites"
                    if(path=="sites-enabled/*.conf") print "limited"
                }
                k=path=""
            }else if(k=="") k=$i
            else if(k=="include") path=$i
        }
    }' "$1") || echo restricted
    case "$includes" in *conf*)
        [ ! -d /etc/nginx/conf.d ] || [ -r /etc/nginx/conf.d ] || echo restricted
        set -- "$@" /etc/nginx/conf.d/*.conf
    ;; esac
    case "$includes" in *sites*|*limited*)
        [ ! -d /etc/nginx/sites-enabled ] || [ -r /etc/nginx/sites-enabled ] || echo restricted
    ;; esac
    case "$includes" in *sites*)
        set -- "$@" /etc/nginx/sites-enabled/*
    ;; *limited*)
        set -- "$@" /etc/nginx/sites-enabled/*.conf
    ;; esac
else
    set -- "$@" /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*
fi
found=0
for file do
    [ -f "$file" ] || continue
    found=1
    case "$(readlink -f "$file")" in
        *.key|*.pem|*.crt|*.env) echo restricted; continue;;
        /etc/nginx/*) ;;
        *) echo restricted; continue;;
    esac
    [ -r "$file" ] || { echo restricted; continue; }
    awk '
    BEGIN {print "site"}
    {
      sub(/#.*/, "")
      gsub(/[{};]/," & ")
      for(i=1;i<=NF;i++){
        token=$i
        if(token==";" || token=="{" || token=="}"){
          if(token=="}")print "end"
          else if(token=="{"){
            if(k=="upstream" || k=="location") print k, v
            else if(k=="server") print "block"
            else print "other"
          } else if(k=="server_name") print k,v
          else if(k=="server" && depth>0) print "member",first
          else if(k=="proxy_pass"){
            if(first ~ /^https?:\/\/[A-Za-z0-9.:[\]_-]+(\/|$)/){
              split(first,p,"/");print (p[1]=="https:" ? "https_pass" : "http_pass"),p[3]
            }else print "unsupported"
          }else if(k=="include"){
            sub(/^\/etc\/nginx\//,"",first)
            if(first!="mime.types" && first!="modules-enabled/*.conf" &&
               (FILENAME!="/etc/nginx/nginx.conf" || (first!="conf.d/*.conf" && first!="sites-enabled/*" && first!="sites-enabled/*.conf"))) print "include_skipped"
          }
          if(token=="{")depth++
          if(token=="}")depth--
          k=first=v=""
        }else if(k=="")k=token
        else if(k=="upstream" || k=="location" || k=="server_name" || k=="server" || k=="include" || k=="proxy_pass"){
          if(first=="")first=token
          if(k=="location" || k=="server_name" || k=="upstream")v=(v=="" ? token : v " " token)
        }
      }
    }' "$file" || echo restricted
done
if [ "$found" = 0 ] && [ ! -d /etc/nginx ]; then echo absent; else echo fallback; fi
"""
)


def routes(text, add, link, clean, warn=None):
    if text.startswith("nginx-events-v1\n"):
        return nginx_routes.parse(text.splitlines()[1:], add, link, clean, warn)
    stack = []
    groups = {}
    servers = []
    partial = False
    reasons = set()
    allowed = r"[A-Za-z0-9._:\[\]-]{1,255}"
    for row in text.splitlines():
        key, _, value = row.partition(" ")
        if key in {"restricted", "include_skipped", "unsupported", "fallback"}:
            partial = True
            reasons.add(
                {
                    "fallback": "Python 3 is unavailable. The basic Nginx reader only covers simple proxy routes in standard locations.",
                    "restricted": "Some Nginx files were unreadable. Check site file permissions for the scan account.",
                    "include_skipped": "Custom Nginx includes were skipped. Review included routes outside conf.d and sites-enabled manually.",
                    "unsupported": "Dynamic or unsupported proxy_pass targets were skipped. Verify these endpoints in the active Nginx configuration.",
                }[key]
            )
        elif key == "site":
            partial |= bool(stack)
            stack = []
        elif key in {"block", "upstream", "location", "other"}:
            if len(stack) >= 64:
                raise ValueError
            if key == "block":
                servers.append({"names": "default", "routes": []})
            stack.append((key, value))
        elif key == "end":
            if stack:
                stack.pop()
            else:
                partial = True
        elif key == "server_name" and servers and any(k == "block" for k, _ in stack):
            names = [
                clean(n)
                for n in value.split()
                if re.fullmatch(r"[A-Za-z0-9.*_-]{1,253}", n)
            ]
            if names:
                servers[-1]["names"] = " ".join(sorted(names))
            else:
                partial = True
        elif (
            key == "member"
            and stack
            and stack[-1][0] == "upstream"
            and re.fullmatch(allowed, value)
        ):
            groups.setdefault(stack[-1][1], set()).add(value)
        elif (
            key in {"pass", "http_pass", "https_pass"}
            and servers
            and any(k == "block" for k, v in stack)
            and re.fullmatch(allowed, value)
        ):
            path = next((v for k, v in reversed(stack) if k == "location"), "/")
            if not re.fullmatch(r"(?:[=~^* ]{1,5})?/[A-Za-z0-9_./-]*", path):
                partial = True
                reasons.add(
                    "Complex Nginx location rules were skipped. Check exact paths and regular expressions manually."
                )
                continue
            servers[-1]["routes"].append(
                (clean(path.removeprefix("= ").strip()), clean(value), key)
            )
        else:
            partial = True
    if not servers and not groups:
        partial = True
    for server in servers:
        for path, endpoint, kind in server["routes"]:
            if (
                endpoint not in groups
                and kind != "pass"
                and (":" not in endpoint or endpoint.endswith("]"))
            ):
                endpoint += ":443" if kind == "https_pass" else ":80"
            proxy = add(
                "proxy",
                server["names"] + " " + path,
                server_name=clean(server["names"]),
                location=path,
            )
            link(
                proxy,
                add("upstream", endpoint),
                "forwards",
                "Nginx proxy_pass",
                "configured",
            )
    for name, members in groups.items():
        if not re.fullmatch(allowed, name):
            partial = True
            continue
        for target in sorted(members):
            link(
                add("upstream", name),
                add("upstream", target),
                "balances",
                "Nginx upstream server",
                "configured",
            )
    if warn:
        for reason in sorted(reasons):
            warn(reason)
    return "partial" if partial or stack else "success"
