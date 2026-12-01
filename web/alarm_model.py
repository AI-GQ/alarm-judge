# -*- coding: utf-8 -*-


alarm_model = \
[
      {"field": "alarm_id", "name": "告警ID", "sample": "e545c082cae9b81f9e7d80872d2abe5a", "type": "string"},

      # ===== 网络层 =====
      {"field": "sip", "name": "源IP", "sample": "127.0.0.1", "type": "string"},
      {"field": "dip", "name": "目的IP", "sample": "127.0.0.1", "type": "string"},
      {"field": "sport", "name": "源端口", "sample": "80", "type": "string"},
      {"field": "dport", "name": "目的端口", "sample": "80", "type": "string"},
      {"field": "protocol", "name": "网络协议", "sample": "http", "type": "string"},
      {"field": "application", "name": "应用层协议", "sample": "dns", "type": "string"},
      {"field": "src_mac", "name": "源MAC", "sample": "00:16:3e:2b:e3:f2", "type": "string"},
      {"field": "dst_mac", "name": "目的MAC", "sample": "00:16:3e:2f:f4:6a", "type": "string"},
      {"field": "dns_type", "name": "DNS类型", "sample": "", "type": "string"},
      {"field": "dns_arecord", "name": "DNS A记录", "sample": "", "type": "string"},

      # ===== 告警主体 =====
      {"field": "attacker", "name": "攻击IP", "sample": "127.0.0.1", "type": "string"},
      {"field": "victim", "name": "受害IP", "sample": "127.0.0.1", "type": "string"},
      {"field": "last_access_time", "name": "最近发生时间", "sample": "2026-11-11 20:00:00", "type": "string"},
      {"field": "first_access_time", "name": "首次发生时间", "sample": "2026-11-11 20:00:00", "type": "string"},
      {"field": "threat_name", "name": "威胁名称", "sample": "基于Basic Authentication认证弱口令", "type": "string"},
      {"field": "category", "name": "告警分类标签", "sample": "网络攻击", "type": "enum", "value": ["网络攻击", "Web攻击", "IOC告警", "其他"]},

      # ===== 等级/结果 =====
      {"field": "alarm_level", "name": "威胁等级", "sample": "低危", "type": "enum", "value": ["低危", "中危", "高危", "危急"]},
      {"field": "attack_result", "name": "攻击结果", "sample": "成功", "type": "enum", "value": ["企图", "成功", "失败", "失陷"]},
      {"field": "confidence", "name": "置信度", "sample": "低", "type": "enum", "value": ["低", "中", "高"]},
      {"field": "attack_count", "name": "告警次数", "sample": "1", "type": "string"},

      # ===== 威胁类型/攻击链 =====
      {"field": "alarm_type", "name": "威胁类型", "sample": "攻击利用/SQL注入", "type": "string"},
      {"field": "kill_chain", "name": "攻击链", "sample": "侦查/端口扫描", "type": "string"},
      {"field": "attack_method", "name": "攻击方法", "sample": "远程", "type": "string"},
      {"field": "attack_campaign", "name": "攻击组织", "sample": "CheatingProgram", "type": "string"},
      {"field": "malicious_family", "name": "恶意家族", "sample": "Minerd/Pupy", "type": "string"},
      {"field": "att_ck", "name": "ATT&CK", "sample": "初始访问-利用面向公众的应用程序", "type": "string"},

      # ===== HTTP 层 =====
      {"field": "uri", "name": "URI", "sample": "/about/_notes/dwsync.xml", "type": "string"},
      {"field": "host", "name": "域名", "sample": "oracle.www.finesun.com.cn", "type": "string"},
      {"field": "cookie", "name": "Cookie", "sample": "", "type": "string"},
      {"field": "agent", "name": "代理/User-Agent", "sample": "", "type": "string"},
      {"field": "referer", "name": "Referer", "sample": "", "type": "string"},
      {"field": "xff", "name": "XFF", "sample": "127.0.0.1", "type": "string"},
      {"field": "http_status", "name": "HTTP状态码", "sample": "200", "type": "string"},
      {"field": "req_header", "name": "请求头", "sample": "", "type": "string"},
      {"field": "req_body", "name": "请求体", "sample": "", "type": "string"},
      {"field": "req_param", "name": "请求参数", "sample": "", "type": "string"},
      {"field": "req_method", "name": "请求方法", "sample": "GET", "type": "string"},
      {"field": "rsp_header", "name": "响应头", "sample": "", "type": "string"},
      {"field": "rsp_body", "name": "响应体", "sample": "", "type": "string"},
      {"field": "payload", "name": "载荷", "sample": "base64 或 hex dump", "type": "string"},
      {"field": "payload_size", "name": "载荷长度", "sample": "512", "type": "string"},

      # ===== 规则/情报 =====
      {"field": "rule_id", "name": "规则ID", "sample": "0x100205d5", "type": "string"},
      {"field": "rule_key", "name": "规则形式", "sample": "host:port:uri", "type": "string"},
      {"field": "rule_version", "name": "规则版本", "sample": "1.0", "type": "string"},
      {"field": "ioc_source", "name": "情报来源", "sample": "云端下发", "type": "string"},
      {"field": "ioc_value", "name": "威胁情报IOC", "sample": "hive.com", "type": "string"},
      {"field": "nid", "name": "NID", "sample": "5782621921543767xxx", "type": "string"},

      # ===== 漏洞 =====
      {"field": "vuln_name", "name": "漏洞名称", "sample": "发现敏感目录探测行为", "type": "string"},
      {"field": "vuln_type", "name": "漏洞类型", "sample": "敏感信息/重要文件泄漏", "type": "string"},
      {"field": "vuln_desc", "name": "漏洞描述", "sample": "", "type": "string"},
      {"field": "vuln_release", "name": "漏洞发布时间", "sample": "2012-01-01 00:00:00", "type": "string"},
      {"field": "vuln_solution", "name": "漏洞解决方案", "sample": "", "type": "string"},
      {"field": "vuln_harm", "name": "漏洞危害", "sample": "", "type": "string"},
      {"field": "affected_system", "name": "受影响操作系统", "sample": "windows", "type": "string"},
      {"field": "code_language", "name": "编程语言", "sample": "python", "type": "string"},
      {"field": "site_app", "name": "建站程序", "sample": "通用", "type": "string"},
      {"field": "cnnvd", "name": "CNNVD编号", "sample": "", "type": "string"},
      {"field": "cve_id", "name": "CVE编号", "sample": "CVE-xx-xx", "type": "string"},

      # ===== 文件 =====
      {"field": "file_content", "name": "文件内容/webshell文件内容", "sample": "", "type": "string"},
      {"field": "file_name", "name": "文件名称", "sample": "admin-ajax.php", "type": "string"},
      {"field": "file_md5", "name": "文件MD5", "sample": "2372842b6c3dbab28ed9754be123f116", "type": "string"},
      {"field": "file_path", "name": "文件路径", "sample": "", "type": "string"},
      {"field": "file_size", "name": "文件大小", "sample": "", "type": "string"},
      {"field": "file_dir", "name": "文件传输方向", "sample": "upload", "type": "string"},

      # ===== 邮件 =====
      {"field": "addressee", "name": "收件人", "sample": "", "type": "string"},
      {"field": "addresser", "name": "发件人", "sample": "", "type": "string"},
      {"field": "cc", "name": "抄送人", "sample": "", "type": "string"},
      {"field": "attachment", "name": "附件", "sample": "", "type": "string"},
      {"field": "subject", "name": "主题", "sample": "", "type": "string"},
      {"field": "mail_info", "name": "邮件正文", "sample": "", "type": "string"},

      # ===== 告警源 =====
      {"field": "serial_num", "name": "告警源标识", "sample": "AAAAA", "type": "string"},
      {"field": "source_ip", "name": "告警源IP", "sample": "127.0.0.1", "type": "string"},
      {"field": "company", "name": "厂商", "sample": "", "type": "string"},

      # ===== 业务字段 =====
      {"field": "is_white", "name": "是否白名单", "sample": "否", "type": "enum", "value": ["否", "是"]},
      {"field": "alarm_tag", "name": "告警标签", "sample": "", "type": "string"},
      {"field": "asset_ip", "name": "资产IP", "sample": "", "type": "string"},
      {"field": "asset_name", "name": "资产名称", "sample": "", "type": "string"},
      {"field": "asset_group", "name": "资产组", "sample": "", "type": "string"},
      {"field": "asset_tag", "name": "资产标签", "sample": "", "type": "string"},
      {"field": "attacker_location", "name": "攻击IP地理信息", "sample": "局域网", "type": "string"},
      {"field": "attacker_asset", "name": "攻击IP资产信息", "sample": "", "type": "string"},
      {"field": "victim_location", "name": "受害IP地理信息", "sample": "局域网", "type": "string"},
      {"field": "victim_asset", "name": "受害IP资产信息", "sample": "", "type": "string"},
      {"field": "specialist", "name": "责任人", "sample": "", "type": "string"},
      {"field": "username", "name": "账号/用户名", "sample": "", "type": "string"},
      {"field": "password", "name": "密码", "sample": "", "type": "string"},
]
