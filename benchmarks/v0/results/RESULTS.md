# Recorded results on the 100 cases

Per case, what each method reported on the vulnerable version (*before*) and on the fixed version (*after*). The same data as JSON: `results.json`.

- **detected**: a reported path passes through a function the fix changed (the measure of the IRIS paper).
- **in function**: an alert is located in such a function.
- **fix apart**: detected before the fix, and no such path after it.

These are positions, not confirmed exploits: see [docs/FINDINGS.md](../../../docs/FINDINGS.md). The cases were visible while the detector was
developed. The three models were each run once on all cases, with the same version of the detector and the same prompts.

| method | detected | alert in fixed function | fix told apart | alerts before |
| --- | --- | --- | --- | --- |
| CodeQL security queries | 20 | 17 | 11 | 2983 |
| IoT_Sentinel, DeepSeek Flash | 67 | 56 | 18 | 3568 |
| IoT_Sentinel, Claude Haiku 5.5 | 65 | 55 | 16 | 3996 |
| IoT_Sentinel, GPT-6 Luna | 60 | 50 | 17 | 2787 |

Cell format: detected / in function / fix apart, alerts before→after.

| case | CWE | CodeQL security queries | IoT_Sentinel, DeepSeek Flash | IoT_Sentinel, Claude Haiku 5.5 | IoT_Sentinel, GPT-6 Luna |
| --- | --- | --- | --- | --- | --- |
| accel-ppp-cve-2022-24704 | CWE-122 | no / no / no, 66→66 | no / no / no, 59→59 | no / no / no, 112→112 | no / no / no, 35→35 |
| asterisk-cve-2017-14100 | CWE-78 | no / no / no, 370→371 | no / no / no, 0→0 | no / no / no, 77→77 | no / no / no, 0→0 |
| atftp-cve-2019-11365 | CWE-121 | yes / yes / no, 10→10 | yes / yes / no, 26→23 | yes / yes / no, 10→10 | yes / no / no, 5→5 |
| axel-cve-2020-13614 | CWE-295 | no / no / no, 12→12 | no / no / no, 1→1 | no / no / no, 1→1 | no / no / no, 0→0 |
| azure-c-shared-utility-cve-2024-29195 | CWE-122 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 0→0 |
| bacnet-stack-cve-2026-21878 | CWE-22 | yes / yes / no, 10→10 | yes / no / no, 2→2 | no / no / no, 2→2 | no / no / no, 0→0 |
| bluez-cve-2022-0204 | CWE-122 | no / no / no, 21→21 | yes / no / no, 68→68 | yes / no / no, 57→57 | yes / no / no, 47→47 |
| bluez-cve-2023-50230 | CWE-122 | no / no / no, 81→81 | no / no / no, 79→79 | no / no / no, 76→76 | no / no / no, 49→49 |
| busybox-cve-2016-2148 | CWE-122 | no / no / no, 413→413 | yes / yes / no, 305→305 | yes / yes / no, 302→302 | yes / yes / no, 236→236 |
| busybox-cve-2023-39810 | CWE-22 | yes / yes / no, 1→1 | no / no / no, 0→0 | yes / yes / no, 13→13 | yes / yes / no, 12→12 |
| cgi-io-cve-2026-62947 | CWE-22 | yes / yes / no, 4→5 | yes / yes / no, 10→10 | yes / yes / no, 11→11 | yes / yes / no, 10→10 |
| civetweb-cve-2020-27304 | CWE-22 | no / no / no, 21→21 | no / no / no, 52→52 | no / no / no, 20→21 | no / no / no, 3→3 |
| civetweb-cve-2025-55763 | CWE-122 | yes / no / no, 40→40 | yes / yes / no, 46→46 | yes / yes / no, 32→32 | yes / yes / no, 45→45 |
| civetweb-cve-2026-29035 | CWE-787 | yes / yes / yes, 43→41 | yes / yes / no, 55→56 | yes / yes / no, 37→38 | yes / yes / no, 54→55 |
| connman-cve-2017-12865 | CWE-121 | no / no / no, 14→14 | yes / yes / no, 31→31 | yes / yes / no, 29→29 | yes / yes / no, 25→25 |
| connman-cve-2021-26675 | CWE-121 | no / no / no, 11→11 | yes / yes / no, 35→35 | yes / yes / no, 32→32 | yes / yes / no, 26→26 |
| connman-cve-2023-28488 | CWE-121 | no / no / no, 10→10 | no / no / no, 32→32 | no / no / no, 30→30 | no / no / no, 27→27 |
| contiki-ng-cve-2021-32771 | CWE-121 | no / no / no, 7→7 | yes / yes / yes, 22→21 | yes / yes / yes, 25→24 | yes / yes / yes, 22→21 |
| contiki-ng-cve-2022-36054 | CWE-787 | no / no / no, 5→5 | yes / yes / no, 25→25 | yes / yes / no, 27→27 | yes / yes / no, 25→25 |
| contiki-ng-cve-2026-81503 | CWE-121 | no / no / no, 4→4 | yes / yes / no, 24→24 | yes / yes / no, 24→24 | yes / yes / no, 23→23 |
| core-moos-cve-2026-85451 | CWE-798 | no / no / no, 7→7 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 | yes / yes / yes, 2→1 |
| coturn-cve-2026-68553 | CWE-134 | no / no / no, 26→26 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 |
| cups-filters-cve-2023-24805 | CWE-78 | yes / yes / no, 2→1 | no / no / no, 0→0 | yes / yes / no, 3→2 | yes / yes / yes, 1→0 |
| dhcpcd-cve-2019-11577 | CWE-121 | no / no / no, 12→12 | no / no / no, 17→17 | no / no / no, 76→76 | no / no / no, 75→75 |
| dnsmasq-cve-2017-14491 | CWE-122 | no / no / no, 66→66 | yes / yes / no, 106→105 | yes / yes / no, 111→110 | yes / yes / no, 67→66 |
| dnsmasq-cve-2017-14492 | CWE-122 | no / no / no, 66→66 | yes / no / no, 104→104 | yes / no / no, 111→111 | yes / no / no, 66→66 |
| dnsmasq-cve-2017-14493 | CWE-121 | no / no / no, 66→66 | yes / yes / no, 67→66 | yes / yes / no, 105→104 | yes / yes / no, 66→65 |
| dnsmasq-cve-2020-25683 | CWE-122 | yes / no / yes, 4→1 | yes / yes / yes, 15→2 | yes / yes / yes, 16→3 | no / no / no, 0→0 |
| dropbear-cve-2016-3116 | CWE-78 | no / no / no, 25→25 | yes / yes / no, 2→2 | yes / yes / no, 8→8 | yes / yes / no, 3→3 |
| dropbear-cve-2016-7406 | CWE-134 | yes / yes / yes, 25→24 | no / no / no, 27→27 | no / no / no, 82→82 | no / no / no, 12→12 |
| dropbear-cve-2025-47203 | CWE-78 | no / no / no, 6→7 | no / no / no, 0→0 | no / no / no, 0→1 | no / no / no, 0→0 |
| esp-idf-cve-2026-45542 | CWE-122 | no / no / no, 0→0 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 |
| freertos-plus-tcp-cve-2025-5688 | CWE-787 | yes / yes / no, 5→5 | yes / no / no, 25→25 | yes / no / no, 17→17 | yes / no / no, 16→16 |
| freertos-plus-tcp-cve-2026-7426 | CWE-787 | no / no / no, 4→4 | yes / yes / no, 27→25 | no / no / no, 20→20 | no / no / no, 15→15 |
| golioth-pouch-cve-2026-23750 | CWE-122 | no / no / no, 0→0 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 |
| ike-scan-fmt-f8dfa4c | CWE-134 | yes / yes / yes, 2→1 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 0→0 |
| inadyn-ssl-8e790b896690 | CWE-295 | yes / yes / yes, 5→4 | no / no / no, 0→0 | no / no / no, 1→1 | no / no / no, 0→0 |
| libcoap-cve-2025-34468 | CWE-120 | no / no / no, 23→23 | yes / yes / no, 101→100 | yes / yes / no, 114→113 | yes / yes / no, 96→95 |
| libmicrohttpd-cve-2021-3466 | CWE-122 | no / no / no, 3→3 | yes / yes / no, 36→35 | yes / yes / no, 33→32 | yes / yes / no, 33→32 |
| libmodbus-cve-2019-14462 | CWE-125 | no / no / no, 0→0 | yes / no / no, 13→13 | yes / no / no, 12→12 | yes / no / no, 8→8 |
| libmodbus-cve-2022-0367 | CWE-122 | no / no / no, 0→0 | yes / yes / no, 13→12 | yes / yes / no, 15→14 | yes / yes / no, 10→9 |
| libmodbus-cve-2024-10918 | CWE-121 | no / no / no, 1→1 | yes / yes / no, 12→12 | yes / yes / no, 12→12 | yes / yes / no, 9→9 |
| libubox-cve-2020-7248 | CWE-121 | yes / yes / yes, 2→1 | yes / no / no, 12→12 | yes / no / no, 14→14 | yes / no / no, 12→12 |
| libwebsockets-cve-2025-11678 | CWE-121 | no / no / no, 8→8 | yes / yes / no, 51→51 | yes / yes / no, 57→57 | yes / yes / no, 17→17 |
| libwebsockets-cve-2026-19773 | CWE-122 | no / no / no, 12→12 | no / no / no, 74→74 | no / no / no, 62→62 | no / no / no, 23→23 |
| lighttpd-cve-2014-2324 | CWE-22 | no / no / no, 33→33 | no / no / no, 22→22 | no / no / no, 2→2 | no / no / no, 22→22 |
| lighttpd-cve-2018-19052 | CWE-22 | no / no / no, 33→33 | no / no / no, 4→4 | no / no / no, 10→10 | no / no / no, 3→3 |
| lighttpd-cve-2022-22707 | CWE-121 | no / no / no, 29→29 | yes / no / no, 156→156 | yes / no / no, 158→158 | yes / no / no, 91→91 |
| linuxptp-cve-2021-3570 | CWE-125 | no / no / no, 7→7 | yes / yes / no, 35→35 | no / no / no, 24→24 | no / no / no, 22→22 |
| lldpd-cve-2015-8011 | CWE-121 | no / no / no, 50→50 | yes / yes / no, 44→44 | yes / yes / no, 72→72 | yes / yes / no, 47→47 |
| lwip-cve-2026-112062 | CWE-121 | no / no / no, 17→17 | yes / yes / yes, 43→42 | yes / yes / no, 57→56 | yes / yes / yes, 30→29 |
| lwip-cve-2026-8836 | CWE-121 | no / no / no, 17→17 | yes / yes / no, 51→51 | yes / yes / no, 54→54 | yes / yes / no, 31→31 |
| miniupnpc-cve-2015-6031 | CWE-120 | no / no / no, 2→2 | no / no / no, 38→38 | yes / yes / no, 39→39 | no / no / no, 36→36 |
| miniupnpc-cve-2017-8798 | CWE-122 | no / no / no, 2→2 | yes / yes / no, 35→35 | yes / yes / no, 35→35 | yes / yes / no, 34→34 |
| mmdvmhost-fmt-fa4c54a | CWE-134 | no / no / no, 16→16 | yes / yes / yes, 2→0 | yes / yes / yes, 3→1 | yes / yes / yes, 2→0 |
| mongoose-cve-2019-12951 | CWE-125 | no / no / no, 9→9 | yes / no / no, 14→14 | no / no / no, 12→12 | no / no / no, 3→3 |
| mongoose-cve-2022-25299 | CWE-22 | no / no / no, 9→9 | yes / yes / yes, 2→1 | yes / yes / yes, 2→1 | yes / yes / no, 2→2 |
| mongoose-cve-2026-73255 | CWE-22 | no / no / no, 5→5 | yes / yes / no, 2→6 | no / no / no, 1→1 | no / no / no, 0→0 |
| moos-ivp-cve-2026-85426 | CWE-78 | no / no / no, 16→16 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 0→0 |
| multimon-ng-fmt-82a0bd8 | CWE-134 | no / no / no, 10→10 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 0→0 |
| mvrpd-fmt-7f92ba338ab4 | CWE-134 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 |
| nanomq-cve-2023-33660 | CWE-125 | no / no / no, 7→7 | yes / yes / no, 83→83 | yes / yes / no, 127→127 | yes / yes / no, 36→36 |
| nanomq-cve-2026-32135 | CWE-122 | no / no / no, 44→44 | yes / yes / no, 100→100 | yes / yes / no, 148→148 | no / no / no, 65→65 |
| net-snmp-fmt-0f87b18 | CWE-134 | no / no / no, 33→33 | no / no / no, 1→1 | no / no / no, 1→1 | no / no / no, 1→1 |
| netatalk-cve-2018-1160 | CWE-787 | no / no / no, 41→41 | yes / yes / yes, 137→136 | yes / yes / no, 125→124 | yes / yes / yes, 89→88 |
| netatalk-cve-2022-23125 | CWE-121 | no / no / no, 41→41 | yes / yes / yes, 89→88 | yes / yes / yes, 137→136 | yes / yes / yes, 87→86 |
| netatalk-cve-2022-43634 | CWE-122 | yes / no / yes, 43→43 | yes / yes / no, 99→99 | yes / yes / no, 106→106 | yes / yes / no, 91→91 |
| netdata-cve-2023-22496 | CWE-78 | no / no / no, 204→204 | no / no / no, 1→1 | no / no / no, 3→3 | no / no / no, 0→0 |
| netopeer2-cve-2026-63201 | CWE-134 | no / no / no, 1→1 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 0→0 |
| netxduo-cve-2026-102721 | CWE-125 | no / no / no, 12→12 | no / no / no, 388→388 | no / no / no, 445→445 | yes / no / yes, 371→371 |
| nuttx-apps-login-c02683e28296 | CWE-798 | yes / yes / no, 32→35 | yes / yes / yes, 3→0 | yes / yes / yes, 3→0 | yes / yes / yes, 3→0 |
| odhcpd-cve-2026-53921 | CWE-121 | no / no / no, 3→3 | yes / yes / no, 19→19 | yes / yes / no, 19→19 | yes / yes / no, 19→19 |
| openfortivpn-cve-2020-7041 | CWE-295 | no / no / no, 3→3 | no / no / no, 1→1 | no / no / no, 0→0 | no / no / no, 1→1 |
| opennds-cve-2023-38316 | CWE-78 | yes / yes / yes, 48→47 | yes / no / yes, 2→0 | yes / no / yes, 2→0 | yes / no / yes, 2→0 |
| opennds-cve-2023-41101 | CWE-122 | no / no / no, 48→48 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 0→0 |
| openwrt-ead-cve-2026-55490 | CWE-787 | no / no / no, 6→6 | yes / yes / no, 18→17 | yes / yes / no, 18→17 | yes / yes / no, 19→18 |
| paho-mqtt-c-ssl-695563fccb5d | CWE-295 | no / no / no, 33→33 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 0→0 |
| paho-mqtt-embedded-c-cve-2021-41036 | CWE-120 | no / no / no, 10→10 | yes / yes / yes, 11→10 | yes / yes / yes, 11→10 | yes / yes / yes, 10→9 |
| picocom-cve-2015-9059 | CWE-78 | no / no / no, 6→6 | no / no / no, 0→0 | no / no / no, 3→3 | no / no / no, 0→0 |
| pjproject-cve-2026-42225 | CWE-295 | no / no / no, 5→5 | no / no / no, 0→0 | no / no / no, 7→7 | no / no / no, 0→0 |
| pppd-cve-2020-8597 | CWE-121 | no / no / no, 49→49 | yes / yes / no, 75→71 | yes / yes / no, 67→63 | yes / yes / no, 50→46 |
| pupnp-cve-2012-5958 | CWE-121 | no / no / no, 23→23 | yes / yes / no, 81→81 | yes / yes / no, 74→74 | yes / yes / no, 72→72 |
| pupnp-cve-2016-8863 | CWE-122 | no / no / no, 8→8 | yes / yes / no, 67→67 | yes / yes / no, 67→67 | yes / yes / no, 54→54 |
| riot-cve-2023-33975 | CWE-787 | no / no / no, 3→3 | yes / no / no, 36→36 | yes / no / no, 33→33 | yes / no / no, 27→27 |
| riot-cve-2024-31225 | CWE-120 | no / no / no, 1→0 | yes / yes / no, 33→31 | yes / yes / no, 32→30 | yes / yes / no, 23→21 |
| riot-cve-2025-66647 | CWE-787 | no / no / no, 0→0 | yes / yes / no, 17→17 | yes / yes / no, 20→20 | yes / yes / no, 17→17 |
| shadowsocks-libev-cve-2017-15924 | CWE-78 | yes / yes / no, 270→270 | yes / no / no, 1→1 | yes / no / no, 1→1 | no / no / no, 0→0 |
| sslh-cve-2022-4639 | CWE-134 | yes / yes / yes, 10→9 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 | yes / yes / yes, 1→0 |
| sthttpd-cve-2017-10671 | CWE-122 | no / no / no, 52→52 | yes / yes / no, 60→59 | yes / yes / no, 47→46 | yes / yes / no, 49→48 |
| tpm2-tools-cve-2021-3565 | CWE-321 | no / no / no, 21→21 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 2→2 |
| ubus-cve-2025-62526 | CWE-122 | no / no / no, 0→0 | yes / yes / no, 11→11 | yes / yes / no, 11→11 | yes / yes / no, 11→11 |
| uhttpd-cve-2019-19945 | CWE-125 | no / no / no, 4→4 | yes / yes / no, 5→5 | yes / no / no, 2→2 | yes / yes / no, 8→8 |
| umdns-cve-2026-30871 | CWE-121 | no / no / no, 1→1 | no / no / no, 14→14 | no / no / no, 14→14 | no / no / no, 14→14 |
| umdns-cve-2026-30872 | CWE-121 | no / no / no, 1→1 | no / no / no, 14→14 | no / no / no, 15→15 | no / no / no, 14→14 |
| unbound-cve-2019-18934 | CWE-78 | no / no / no, 24→24 | no / no / no, 0→0 | no / no / no, 0→0 | no / no / no, 0→0 |
| ustream-ssl-fs3465-c6b4c48 | CWE-295 | no / no / no, 0→0 | yes / yes / no, 1→1 | yes / yes / no, 1→1 | yes / yes / no, 1→2 |
| wakaama-cve-2021-41040 | CWE-125 | no / no / no, 5→6 | yes / yes / no, 27→27 | yes / yes / no, 63→63 | yes / yes / no, 43→43 |
| wpa-supplicant-cve-2014-3686 | CWE-78 | yes / yes / yes, 8→4 | yes / yes / yes, 2→0 | yes / yes / yes, 2→0 | no / no / no, 0→0 |
| wpa-supplicant-cve-2015-1863 | CWE-122 | no / no / no, 104→104 | yes / yes / yes, 136→135 | yes / yes / yes, 123→122 | yes / yes / yes, 105→104 |
| zephyr-cve-2026-8023 | CWE-22 | no / no / no, 10→10 | yes / yes / no, 8→8 | yes / yes / no, 8→8 | no / no / no, 0→0 |
