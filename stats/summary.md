# Bear Builds Honeynet v1 summary

Generated UTC: 2026-11-29T13:10:25Z
Observed range: 2025-11-22T00:31:14.133884Z to 2026-11-28T20:15:44.776303Z
Attacker events: 9,793,688
Unique source IP endpoints: 58,270
AI/devops trap events: 68,145
Distinct login usernames: 295,359
Distinct plaintext login passwords: 393,405
Distinct username/password pairs: 896,256
7-day blocklist endpoints: 8,481
30-day blocklist endpoints: 22,129
Distinct download URLs: 126

## Events by month
- 2025-11: 114,889
- 2025-12: 490,852
- 2026-01: 533,553
- 2026-02: 293,118
- 2026-03: 343,821
- 2026-04: 470,298
- 2026-05: 492,129
- 2026-06: 208,534
- 2026-07: 463,969
- 2026-08: 1,040,880
- 2026-09: 941,398
- 2026-10: 1,104,206
- 2026-11: 3,296,041

## Events by service
- ` "citrix-access" `: 1,467
- ` "confluence-access" `: 283
- ` "confluence-login" `: 1
- ` "cpanel-access" `: 3,574
- ` "cpanel-bait" `: 20
- ` "cpanel-login" `: 1,054
- ` "dockerapi-access" `: 4,639
- ` "dockerapi-bait" `: 20
- ` "dockerapi-prompt" `: 609
- ` "edge-http-capture" `: 1,269
- ` "elasticsearch-access" `: 5,963
- ` "elasticsearch-bait" `: 121
- ` "elasticsearch-prompt" `: 184
- ` "flowise-access" `: 1,186
- ` "flowise-bait" `: 104
- ` "flowise-login" `: 4
- ` "fortigate-access" `: 32,963
- ` "fortigate-login" `: 1,428,620
- ` "ftp" `: 64,920
- ` "gitlab-access" `: 3,706
- ` "gitlab-bait" `: 22
- ` "gitlab-login" `: 9
- ` "globalprotect-access" `: 180,750
- ` "globalprotect-bait" `: 21
- ` "globalprotect-login" `: 113,019
- ` "godaddy-access" `: 1,332
- ` "godaddy-login" `: 69
- ` "grafana-access" `: 2,390
- ` "grafana-bait" `: 115
- ` "grafana-login" `: 1,279
- ` "http-capture-delivery" `: 40,788
- ` "http-edge" `: 5,118
- ` "ivanti-access" `: 14,735
- ` "ivanti-bait" `: 4
- ` "ja4-proxy" `: 68,719
- ` "jenkins-access" `: 3,671
- ` "jenkins-bait" `: 6
- ` "jenkins-login" `: 540
- ` "k8s-access" `: 11,683
- ` "k8s-bait" `: 21
- ` "k8s-prompt" `: 457
- ` "kinsta-access" `: 1,154
- ` "kinsta-login" `: 69
- ` "litespeed-access" `: 186,684
- ` "litespeed-bait" `: 759
- ` "mcp-access" `: 306
- ` "mcp-prompt" `: 63
- ` "mongodb-command" `: 4,052
- ` "mongodb-login" `: 40
- ` "mysql" `: 248,780
- ` "n8n-access" `: 1,534
- ` "n8n-bait" `: 91
- ` "n8n-login" `: 4
- ` "ollama-access" `: 23,936
- ` "ollama-bait" `: 33
- ` "ollama-prompt" `: 364
- ` "openwebui-access" `: 4,964
- ` "openwebui-bait" `: 25
- ` "openwebui-login" `: 96
- ` "payload-capture" `: 34,164
- ` "phpbait-access" `: 4,077
- ` "phpbait-bait" `: 11
- ` "phpmyadmin-access" `: 9,081
- ` "phpmyadmin-login" `: 983
- ` "redis-command" `: 13,289
- ` "redis-login" `: 61
- ` "render-access" `: 1
- ` "siteground-access" `: 1,125
- ` "siteground-login" `: 94
- ` "ssh" `: 3,029,840
- ` "ssh-session" `: 4,207,380
- ` "wordpress-admin-ajax" `: 1,633
- ` "wordpress-api" `: 1,085
- ` "wordpress-artifacts" `: 1,030
- ` "wordpress-config-leak" `: 2,406
- ` "wordpress-cron" `: 7
- ` "wordpress-dropper" `: 1,361
- ` "wordpress-enumeration" `: 11,628
- ` "wordpress-login" `: 1,124
- ` "wpengine-access" `: 3,860
- ` "wpengine-bait" `: 21
- ` "wpengine-login" `: 343
- ` "xmlrpc" `: 675

## Events by persona
- ` "astro" `: 2,817
- ` "citrix-netscaler-gateway" `: 1,467
- ` "confluence" `: 284
- ` "docker-engine-api" `: 5,268
- ` "elasticsearch" `: 6,268
- ` "flowise" `: 1,294
- ` "fortinet-fortigate-sslvpn" `: 1,461,583
- ` "gitlab-ce" `: 3,737
- ` "grafana" `: 3,784
- ` "ivanti-connect-secure" `: 14,739
- ` "jenkins-ci" `: 4,217
- ` "kubernetes-apiserver" `: 12,161
- ` "laravel" `: 122
- ` "mcp-filesystem" `: 369
- ` "mongodb" `: 4,092
- ` "n8n" `: 1,629
- ` "nextjs" `: 17,776
- ` "ollama" `: 24,333
- ` "open-webui" `: 5,085
- ` "paloalto-globalprotect" `: 293,790
- ` "php-apache-laravel" `: 4,088
- ` "redis" `: 13,350
- ` "render-platform" `: 1
- ` "test-honeypot" `: 6,495,068
- ` "unknown" `: 1,324,356
- ` "wordpress" `: 92,010

## Top 20 regions as logged (not attacker countries)
- 8,467,963: ` "local-test" `

## Top 20 shell commands (untrusted text)
- 393,949: ` "uname -s -v -n -r -m" `
- 163,905: ` "echo -e \"\\x6F\\x6B\"" `
- 34,679: ` "/bin/./uname -s -v -n -r -m" `
- 26,385: ` "uname -a" `
- 20,050: ` "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH\nuname=$(uname -s -v -n -m 2>/dev/null || /bin/uname -s -v -n -m 2>/dev/null || /usr/bin/uname -s -v -n -m 2>/dev/null || busybox uname -s -v -n -m 2>/dev/null || ( [ -f /proc/version ] && head -1 /proc/version | cut -d' ' -f1 ) || ( [ -f /etc/os-release ] && grep '^ID=' /etc/os-release | cut -d= -f2 | tr -d '\"' ) || echo \"\")\narch=$(uname -m 2>/dev/null || /bin/uname -m 2>/dev/null || /usr/bin/uname -m 2>/dev/null || busybox uname -m 2>/dev/null || ( [ -f /proc/cpuinfo ] && grep -q \"lm\" /proc/cpuinfo && echo x86_64 ) || ( [ -f /proc/cpuinfo ] && grep -q \"CPU architecture: 8\" /proc/cpuinfo && echo aarch64 ) || ( [ -f /proc/cpuinfo ] && grep -q \"CPU architecture: 7\" /proc/cpuinfo && echo armv7l ) || echo \"\")\nuptime=$(cat /proc/uptime 2>/dev/null || busybox cat /proc/uptime 2>/dev/null)\ncpus=$(nproc 2>/dev/null || /usr/bin/nproc 2>/dev/null || busybox nproc 2>/dev/null || grep -c \"^processor\" /proc/cpuinfo 2>/dev/null)\ncpu_model=$( { lscpu 2>/dev/null | awk -F: '/Model name/ {print $2}'; grep -m1 -E \"^model name\" /proc/cpuinfo 2>/dev/null | cut -d: -f2-; grep -m1 -E \"^Hardware\" /proc/cpuinfo 2>/dev/null | cut -d: -f2-; cat /proc/device-tree/model 2>/dev/null; } | sed '/^$/d; /unknown/d; s/^[[:space:]]*//; s/[[:space:]]*$//; s/ AArch64 Processor$//; s/ Processor$//; s/ CPU$//' | head -1 )\ngpu_info=$( (lspci 2>/dev/null | grep -i vga; lspci 2>/dev/null | grep -i nvidia; busybox lspci 2>/dev/null | grep -i vga; busybox lspci 2>/dev/null | grep -i nvidia) 2>/dev/null )\nlast_output=$(last 2>/dev/null)\nfilter_output=$( ( export LANG=C LC_ALL=C; echo '===SHELL_BEHAVIOR==='; printf 'path_err='; ( ./xxxxxx 2>&1 || true ) | ( head -c 250 2>/dev/null || busybox head -c 250 2>/dev/null || dd bs=250 count=1 2>/dev/null ) | ( tr -d '\\n' 2>/dev/null || busybox tr -d '\\n' 2>/dev/null || cat ); printf '\\n'; printf 'cmd_err='; ( xxxxxx 2>&1 || true ) | ( head -c 250 2>/dev/null || busybox head -c 250 2>/dev/null || dd bs=250 count=1 2>/dev/null ) | ( tr -d '\\n' 2>/dev/null || busybox tr -d '\\n' 2>/dev/null || cat ); printf '\\n'; printf 'execute_err='; out=$(bash -c 'printf \"#!/bin/bash\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1); case \"$out\" in *xxxxxx*) ;; *) out=$(/bin/bash -c 'printf \"#!/bin/bash\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1); case \"$out\" in *xxxxxx*) ;; *) out=$(/usr/bin/bash -c 'printf \"#!/bin/bash\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1); case \"$out\" in *xxxxxx*) ;; *) out=$(busybox sh -c 'printf \"#!/bin/sh\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1 || sh -c 'printf \"#!/bin/sh\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1); esac; esac; esac; printf '%s' \"$out\" | ( head -c 250 2>/dev/null || busybox head -c 250 2>/dev/null || dd bs=250 count=1 2>/dev/null ) | ( tr -d '\\n' 2>/dev/null || busybox tr -d '\\n' 2>/dev/null || cat ); printf '\\n'; echo '===DONE===' ) 2>&1 )\necho \"UNAME:$uname\"\necho \"ARCH:$arch\"\necho \"UPTIME:$uptime\"\necho \"CPUS:$cpus\"\necho \"CPU_MODEL:$cpu_model\"\necho \"GPU:$gpu_info\"\necho \"LAST:$last_output\"\necho \"FILTER:$filter_output\"" `
- 14,954: ` "cd ~; chattr -ia .ssh; lockr -ia .ssh" `
- 998: ` "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-} LC_ALL=C LANG=C\nuname=$(for c in uname /bin/uname /usr/bin/uname 'busybox uname' 'toybox uname'; do v=$($c -s -v -n -m 2>/dev/null) && [ -n \"$v\" ] && { printf '%s\\n' \"$v\"; exit; }; done; IFS= read -r v < /proc/version && printf '%s\\n' \"$v\") 2>/dev/null\narch=$(for c in uname /bin/uname /usr/bin/uname 'busybox uname' 'toybox uname'; do v=$($c -m 2>/dev/null) && [ -n \"$v\" ] && { printf '%s\\n' \"$v\"; exit; }; done; for c in arch 'busybox arch' 'toybox arch'; do v=$($c 2>/dev/null) && [ -n \"$v\" ] && { printf '%s\\n' \"$v\"; exit; }; done; printf '%s\\n' unknown)\nuptime=$(IFS= read -r v < /proc/uptime && printf '%s\\n' \"$v\" || cat /proc/uptime 2>/dev/null || busybox cat /proc/uptime 2>/dev/null || toybox cat /proc/uptime 2>/dev/null) 2>/dev/null\ncpus=$(unset OMP_NUM_THREADS OMP_THREAD_LIMIT; for c in nproc /usr/bin/nproc 'busybox nproc' 'toybox nproc'; do v=$($c 2>/dev/null) || continue; case $v in ''|*[!0-9]*) continue ;; esac; [ \"$v\" -gt 0 ] 2>/dev/null && { printf '%s\\n' \"$v\"; exit; }; done; for a in awk 'busybox awk' 'toybox awk'; do $a 'BEGIN { exit 0 }' </dev/null 2>/dev/null && break; done; v=$($a 'function count(s, a,b,n,i,t,m) { gsub(/[[:space:]]/,\"\",s); n=split(s,a,\",\"); for(i=1;i<=n;i++) { if(a[i]!~/^[0-9]+(-[0-9]+)?$/) return 0; m=split(a[i],b,\"-\"); if(m==2 && b[2]+0<b[1]+0) return 0; t+=(m==2?b[2]-b[1]+1:1) } return t } BEGIN { while((getline s < \"/proc/self/status\")>0) if(s~/^Cpus_allowed_list:/) { sub(/^[^:]*:/,\"\",s); n=count(s); if(n>0) { print n; exit } } }' 2>/dev/null); [ -n \"$v\" ] && { printf '%s\\n' \"$v\"; exit; }; for c in getconf 'busybox getconf' 'toybox getconf'; do v=$($c _NPROCESSORS_ONLN 2>/dev/null) || continue; case $v in ''|*[!0-9]*) continue ;; esac; [ \"$v\" -gt 0 ] 2>/dev/null && { printf '%s\\n' \"$v\"; exit; }; done; v=$($a 'BEGIN { if((getline s < \"/sys/devices/system/cpu/online\")>0 && s~/^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$/) { k=split(s,a,\",\"); for(i=1;i<=k;i++) { m=split(a[i],b,\"-\"); if(m==2 && b[2]+0<b[1]+0) { n=0; break } n+=(m==2?b[2]-b[1]+1:1) } if(n>0) { print n; exit } } while((getline s < \"/proc/cpuinfo\")>0) { if(s~/^[[:space:]]*processor[[:space:]]*:[[:space:]]*[0-9]+[[:space:]]*$/ || s~/^[[:space:]]*processor[[:space:]]+[0-9]+:/) n++; if(s~/^[[:space:]]*#[[:space:]]*processors[[:space:]]*:/) { sub(/^[^:]*:/,\"\",s); p=s+0 } } if(n>0) print n; else if(p>0) print p }' 2>/dev/null); printf '%s\\n' \"${v:-unknown}\")\ncpu_model=$(for a in awk 'busybox awk' 'toybox awk'; do $a 'BEGIN { exit 0 }' </dev/null 2>/dev/null && break; done; r() { [ -r \"$1\" ] || return; while IFS= read -r s || [ -n \"$s\" ]; do printf '%s\\n' \"$s\"; done < \"$1\"; }; v=$({ lscpu 2>/dev/null || busybox lscpu 2>/dev/null || toybox lscpu 2>/dev/null; printf '\\n@@CPUINFO@@\\n'; r /proc/cpuinfo; printf '\\n@@MIDR@@\\n'; for f in /sys/devices/system/cpu/cpu[0-9]*/regs/identification/midr_el1; do r \"$f\"; done; } | $a 'function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, \"\", s); return s } function useful(s, t) { t=tolower(trim(s)); return t!=\"\" && t!~/^(unknown|undefined|unspecified|not specified|not available|not present|not installed|default string|to be filled by o\\.e\\.m\\.|n\\/a|none|null|\\(null\\)|-|(0x)?[0-9a-f]+)$/ && t!~/^(unknown|unidentified|unrecognized)([[:space:]]|$)/ && t!~/^(armv[0-9]+(-compatible)?|aarch64|arm64|arm)([[:space:]]+processor|[[:space:]]*\\(|$)/ && t!~/^(armv[0-9]+|aarch64|arm64|arm|processor|cpu|riscv(32|64)?|risc-v|x86_64|amd64|i[3-6]86|ppc64(le)?|powerpc|loongarch64|s390x)$/; } function number(s, n,i,d) { s=tolower(trim(s)); n=0; if(s~/^0x[0-9a-f]+$/) { for(i=3;i<=length(s);i++) { d=index(\"0REDACTEDf\",substr(s,i,1))-1; n=n*16+d } return n; } return s~/^[0-9]+$/ ? s+0 : -1; } function addname(s) { if(useful(s) && !names[s]++) name[++nn]=s } function arm(impl,part, id,s) { impl=number(impl); part=number(part); if(impl<0 || impl>255 || part<0 || part>4095) return; id=sprintf(\"%02x:%03x\",impl,part); if(ids[id]++) return; s=parts[id]; if(s==\"\") s=\"ARM implementer=0x\" substr(id,1,2) \" part=0x\" substr(id,4); core[++nc]=s; } function addraw(s) { if(s!=\"\" && !rawseen[s]++) raw[++nr]=s } function flush() { addname(model); if(implementer!=\"\" && part!=\"\") arm(implementer,part); if(mvendor!=\"\" || march!=\"\" || mimp!=\"\") addraw(\"RISC-V mvendorid=\" mvendor \" marchid=\" march \" mimpid=\" mimp); model=implementer=part=\"\"; mvendor=march=mimp=\"\"; } function table(impl,s, a,b,n,i) { n=split(s,a,\" \"); for(i=1;i<=n;i++) { split(a[i],b,\"=\"); parts[impl \":\" b[1]]=b[2] } } function output(a,n, i) { for(i=1;i<=n;i++) printf \"%s%s\",(i>1?\" + \":\"\"),a[i] } BEGIN { table(\"41\",\"b76=ARM1176 c05=Cortex-A5 c07=Cortex-A7 c08=Cortex-A8 c09=Cortex-A9 c0d=Cortex-A17 c0e=Cortex-A17 c0f=Cortex-A15 d01=Cortex-A32 d02=Cortex-A34 d03=Cortex-A53 d04=Cortex-A35 d05=Cortex-A55 d06=Cortex-A65 d07=Cortex-A57 d08=Cortex-A72 d09=Cortex-A73 d0a=Cortex-A75 d0b=Cortex-A76 d0c=Neoverse-N1 d0d=Cortex-A77 d0e=Cortex-A76AE d40=Neoverse-V1 d41=Cortex-A78 d42=Cortex-A78AE d44=Cortex-X1 d46=Cortex-A510 d47=Cortex-A710 d48=Cortex-X2 d49=Neoverse-N2 d4a=Neoverse-E1 d4b=Cortex-A78C d4d=Cortex-A715 d4e=Cortex-X3 d4f=Neoverse-V2 d80=Cortex-A520 d81=Cortex-A720 d82=Cortex-X4 d84=Neoverse-V3 d85=Cortex-X925 d87=Cortex-A725\"); table(\"42\",\"00f=Brahma-B15 100=Brahma-B53 516=ThunderX2\"); table(\"43\",\"0a0=ThunderX 0a1=ThunderX-88XX 0a2=ThunderX-81XX 0a3=ThunderX-83XX 0af=ThunderX2-99xx\"); table(\"46\",\"001=A64FX\"); table(\"4e\",\"000=Denver 003=Denver-2 004=Carmel\"); table(\"50\",\"000=X-Gene\"); table(\"51\",\"001=Oryon 00f=Scorpion 02d=Scorpion 04d=Krait 06f=Krait 201=Kryo 205=Kryo 211=Kryo 800=Falkor-V1/Kryo 801=Kryo-V2 802=Kryo-3XX-Gold 803=Kryo-3XX-Silver 804=Kryo-4XX-Gold 805=Kryo-4XX-Silver c00=Falkor c01=Saphira\"); table(\"c0\",\"ac3=Ampere-1 ac4=Ampere-1a\"); } /^@@CPUINFO@@$/ { section=1; next } /^@@MIDR@@$/ { flush(); section=2; next } section==2 { s=tolower(trim($0)); sub(/^0x/,\"\",s); if(s!~/^[0-9a-f]+$/ || length(s)<8) next; s=substr(s,length(s)-7); arm(\"0x\" substr(s,1,2),\"0x\" substr(s,5,3)); next; } section==1 && /^[[:space:]]*$/ { flush(); next } { pos=index($0,\":\"); if(!pos) next; key=tolower(trim(substr($0,1,pos-1))); value=trim(substr($0,pos+1)); if(section==0) { if(key==\"model name\" && useful(value) && !lsseen[value]++) ls[++nl]=value; if(key==\"bios model name\" && useful(value) && !biosseen[value]++) bios[++nb]=value; next; } if(key==\"processor\" && value~/^[0-9]+$/) flush(); if(key==\"cpu implementer\") implementer=value; if(key==\"cpu part\") part=value; if(key==\"mvendorid\") mvendor=value; if(key==\"marchid\") march=value; if(key==\"mimpid\") mimp=value; if(key~/^(model name|cpu model|cpu|uarch|cpu type|processor)$/ && useful(value)) { if(model==\"\" || key==\"model name\" || key==\"uarch\") model=value; } if(key~/^processor[[:space:]]+[0-9]+$/ && value~/machine[[:space:]]*=/) { s=value; sub(/^.*machine[[:space:]]*=[[:space:]]*/,\"\",s); sub(/[,[:space:]].*$/,\"\",s); if(s!=\"\") addraw(\"IBM S/390 machine \" s); } } END { flush(); if(nn>0) { output(name,nn); if(nc>1) { printf \" [cores: \"; output(core,nc); printf \"]\" } } else if(nc>1) { output(core,nc); } else if(nl>0) { output(ls,nl); } else if(nb>0) { output(bios,nb); } else if(nc>0) { output(core,nc); } else if(nr>0) { output(raw,nr); } if(nn+nc+nl+nb+nr>0) print \"\"; }' 2>/dev/null); [ -n \"$v\" ] && { printf '%s\\n' \"$v\"; exit; }; if ! $a 'BEGIN { exit 0 }' </dev/null 2>/dev/null; then v=$(emit() { [ -n \"$1\" ] || return; case \"$seen\" in *\"|$1|\"*) return ;; esac; printf '%s%s' \"$sep\" \"$1\"; sep=' + '; seen=\"$seen|$1|\"; }; rec() { if [ -n \"$n\" ]; then emit \"$n\"; elif [ -n \"$i\" ] && [ -n \"$p\" ]; then emit \"ARM implementer=$i part=$p\"; fi; n= i= p=; }; n= i= p= seen= sep=; if [ -r /proc/cpuinfo ]; then while IFS=: read -r k x || [ -n \"$k$x\" ]; do k=${k#\"${k%%[![:space:]]*}\"}; k=${k%\"${k##*[![:space:]]}\"}; x=${x#\"${x%%[![:space:]]*}\"}; x=${x%\"${x##*[![:space:]]}\"}; case \"$k\" in '') rec ;; processor) case \"$x\" in *[!0-9]*) ;; *) rec ;; esac ;; 'CPU implementer') i=$x ;; 'CPU part') p=$x ;; 'model name'|'Model Name'|'cpu model'|cpu|uarch|'cpu type'|Processor) case \"$x\" in ''|[Uu][Nn][Kk][Nn][Oo][Ww][Nn]*|[Nn]/[Aa]|[Aa][Rr][Mm]*[Pp]rocessor*|[Aa][Aa][Rr][Cc][Hh]64*) ;; *) case \"$x\" in *[!0-9]*) n=$x ;; esac ;; esac ;; esac; done < /proc/cpuinfo; rec; fi); [ -n \"$v\" ] && { printf '%s\\n' \"$v\"; exit; }; fi; v=$(for d in /sys/firmware/devicetree/base /proc/device-tree; do [ -d \"$d/cpus\" ] || continue; for f in \"$d\"/cpus/*/compatible; do [ -r \"$f\" ] || continue; tr '\\000' '\\n' < \"$f\" 2>/dev/null || busybox tr '\\000' '\\n' < \"$f\" 2>/dev/null || toybox tr '\\000' '\\n' < \"$f\" 2>/dev/null; done; break; done | $a 'NF && !seen[$0]++ { printf \"%s%s\",n++?\" + \":\"CPU compatible: \",$0 } END { if(n) print \"\" }' 2>/dev/null); printf '%s\\n' \"${v:-unknown ($arch)}\")\ngpu_info=$(for a in awk 'busybox awk' 'toybox awk'; do $a 'BEGIN { exit 0 }' </dev/null 2>/dev/null && break; done; r() { [ -r \"$1\" ] || return; while IFS= read -r s || [ -n \"$s\" ]; do printf '%s\\n' \"$s\"; done < \"$1\"; }; v=$(for c in lspci 'busybox lspci' 'toybox lspci'; do p=$($c -Dnn 2>/dev/null) || p=; [ -n \"$p\" ] || { p=$($c -nn 2>/dev/null) || p=; }; [ -n \"$p\" ] || { p=$($c 2>/dev/null) || p=; }; p=$(printf '%s\\n' \"$p\" | $a '{ s=tolower($0) } s~/\\[03[0-9a-f][0-9a-f]\\]/ || s~/(vga compatible|3d|display) controller/ || s~/(^|[[:space:]])(class[[:space:]]+)?03[0-9a-f][0-9a-f]:[[:space:]]/ { if(!seen[$0]++) print }' 2>/dev/null); [ -n \"$p\" ] && { printf '%s\\n' \"$p\"; break; }; done); if [ -n \"$v\" ]; then printf '%s\\n' \"$v\"; else for d in /sys/bus/pci/devices/*; do c=$(r \"$d/class\"); case $c in 0x03????) x=$(r \"$d/vendor\"); y=$(r \"$d/device\"); printf '%s display controller [%s:%s]\\n' \"${d##*/}\" \"${x#0x}\" \"${y#0x}\" ;; esac; done; fi; for d in /sys/class/drm/card[0-9]* /sys/class/drm/renderD[0-9]*; do [ -d \"$d/device\" ] || continue; case ${d##*/} in *-*) continue ;; esac; e=$(r \"$d/device/uevent\"); case $e in *PCI_SLOT_NAME=*) continue ;; esac; p=$(CDPATH= cd -P \"$d/device\" 2>/dev/null && pwd -P); [ -n \"$p\" ] || continue; x=$(printf '%s\\n' \"$e\" | $a '/^DRIVER=/ { sub(/^DRIVER=/,\"\"); print; exit }' 2>/dev/null); printf '%s DRM device: %s\\n' \"$p\" \"${x:-unknown}\"; done | $a '!seen[$0]++' 2>/dev/null)\nlast_output=$(last 2>/dev/null)\nfilter_output=$( ( export LANG=C LC_ALL=C; echo '===SHELL_BEHAVIOR==='; printf 'path_err='; ( ./xxxxxx 2>&1 || true ) | ( head -c 250 2>/dev/null || busybox head -c 250 2>/dev/null || dd bs=250 count=1 2>/dev/null ) | ( tr -d '\\n' 2>/dev/null || busybox tr -d '\\n' 2>/dev/null || cat ); printf '\\n'; printf 'cmd_err='; ( xxxxxx 2>&1 || true ) | ( head -c 250 2>/dev/null || busybox head -c 250 2>/dev/null || dd bs=250 count=1 2>/dev/null ) | ( tr -d '\\n' 2>/dev/null || busybox tr -d '\\n' 2>/dev/null || cat ); printf '\\n'; printf 'execute_err='; out=$(bash -c 'printf \"#!/bin/bash\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1); case \"$out\" in *xxxxxx*) ;; *) out=$(/bin/bash -c 'printf \"#!/bin/bash\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1); case \"$out\" in *xxxxxx*) ;; *) out=$(/usr/bin/bash -c 'printf \"#!/bin/bash\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1); case \"$out\" in *xxxxxx*) ;; *) out=$(busybox sh -c 'printf \"#!/bin/sh\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1 || sh -c 'printf \"#!/bin/sh\\necho \\\"xxxxxx\\\"\\n\" > filter && chmod +x filter && ./filter && rm -rf filter' 2>&1); esac; esac; esac; printf '%s' \"$out\" | ( head -c 250 2>/dev/null || busybox head -c 250 2>/dev/null || dd bs=250 count=1 2>/dev/null ) | ( tr -d '\\n' 2>/dev/null || busybox tr -d '\\n' 2>/dev/null || cat ); printf '\\n'; echo '===DONE===' ) 2>&1 )\nprintf 'UNAME:%s\\n' \"$uname\"\nprintf 'ARCH:%s\\n' \"$arch\"\nprintf 'UPTIME:%s\\n' \"$uptime\"\nprintf 'CPUS:%s\\n' \"$cpus\"\nprintf 'CPU_MODEL:%s\\n' \"$cpu_model\"\nprintf 'GPU:%s\\n' \"$gpu_info\"\nprintf 'LAST:%s\\n' \"$last_output\"\nprintf 'FILTER:%s\\n' \"$filter_output\"" `
- 982: ` "EMAIL_REDACTED" `
- 628: ` "uname -s -v -n -r" `
- 605: ` "\u0000" `
- 562: ` "hostname" `
- 553: ` "uname -s -m" `
- 501: ` "MGLNDD_HONEYPOT_IP_21" `
- 469: ` "HELP" `
- 432: ` "uname -s -v -n -r-m" `
- 428: ` "cat /proc/cpuinfo|grep name|cut -f2 -d':'|uniq -c ; uname -a" `
- 395: ` "whoami" `
- 315: ` "\u0000\f\u0000" `
- 315: ` "STAT" `
- 307: ` "pwd" `

## Top 20 user agents (untrusted text)
- 1,327,646: ` "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0" `
- 173,579: ` "Mozilla/5.0" `
- 44,006: ` "curl/8.7.1" `
- 32,015: ` "Go-http-client/1.1" `
- 23,346: ` "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36 Edg/115.0.1901.203" `
- 21,438: ` "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36" `
- 13,388: ` "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.4896.88 Safari/537.36" `
- 13,310: ` "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36" `
- 13,041: ` "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" `
- 10,566: ` "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36" `
- 10,183: ` "Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)" `
- 9,696: ` "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36" `
- 9,368: ` "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.6312.86 Safari/537.36" `
- 6,882: ` "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36" `
- 6,606: ` "Mozilla/5.0 (compatible; Infrawatch/1.0; +https://infrawat.ch/)" `
- 6,491: ` "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36" `
- 5,982: ` "Mozilla/5.0 (Windows NT 10.0; rv:78.0) Gecko/20100101 Firefox/78.0" `
- 4,606: ` "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0" `
- 4,537: ` "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0" `
- 4,406: ` "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Firefox/121.0" `

## Limitations
Region is retained as logged, not inferred geography. Observed labels may describe sensor configuration; no country attribution or geolocation is invented.
Missing historical plaintext passwords are not invented. See summary.json for exact extraction and coverage details.
Commands and URLs are untrusted evidence; do not execute or visit them.

## Hash-only capture and credential redactions
Raw bytes and previews are not published. Embedded executable/archive and private-key material, and approved scanner-flagged credential spans, are represented by SHA-256/length tokens. Redacted credentials are omitted from ranked wordlists and pairs.
