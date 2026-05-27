#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LogIDS Detector - Systeme de detection d'intrusion base sur les logs
Auteur : Jamein N. Dietrich A.

Outil educatif pour :
- Analyser les logs Apache, Nginx et SSH
- Detecter les attaques par force brute SSH
- Detecter les scans de ports
- Detecter les injections SQL, XSS et path traversal
- Detecter les user-agents suspects
- Generer des rapports HTML
- Mode demo avec logs simules
"""

import argparse
import os
import re
import sys
import random
from datetime import datetime, timedelta
from collections import defaultdict


# ============================================================
# SECTION : Regles de detection
# ============================================================

REGLES_DETECTION = {
    "bruteforce_ssh": {
        "nom": "Detection force brute SSH",
        "description": "Detecte les tentatives de connexion SSH repetees depuis une meme IP",
        "seuil": 5,
        "fenetre_temps": 300,  # secondes (5 minutes)
        "gravite": "ELEVEE"
    },
    "scan_ports": {
        "nom": "Detection scan de ports",
        "description": "Detecte les tentatives de connexion sur de multiples ports",
        "seuil": 10,
        "fenetre_temps": 60,
        "gravite": "MOYENNE"
    },
    "sql_injection": {
        "nom": "Detection injection SQL",
        "description": "Detecte les tentatives d'injection SQL dans les requetes HTTP",
        "gravite": "CRITIQUE"
    },
    "xss": {
        "nom": "Detection XSS",
        "description": "Detecte les tentatives de Cross-Site Scripting",
        "gravite": "ELEVEE"
    },
    "path_traversal": {
        "nom": "Detection path traversal",
        "description": "Detecte les tentatives de traversal de repertoire",
        "gravite": "ELEVEE"
    },
    "user_agent_suspect": {
        "nom": "Detection user-agent suspect",
        "description": "Detecte les user-agents associes a des outils de scan ou d'attaque",
        "gravite": "MOYENNE"
    }
}

# Patterns d'injection SQL
PATTERNS_SQL = [
    r"(?i)(\bunion\b\s+\bselect\b)",
    r"(?i)(\bselect\b\s+.+\s+\bfrom\b)",
    r"(?i)(\binsert\b\s+\binto\b)",
    r"(?i)(\bdrop\b\s+\btable\b)",
    r"(?i)(\bdelete\b\s+\bfrom\b)",
    r"(?i)(\bupdate\b\s+.+\s+\bset\b)",
    r"(?i)(or\s+1\s*=\s*1)",
    r"(?i)('\s*(or|and)\s+.*--)",
    r"(?i)(;\s*--)",
    r"(?i)(\bexec\b\s*\()",
    r"(?i)(\bxp_cmdshell\b)",
    r"(?i)(\bwaitfor\b\s+\bdelay\b)",
    r"(?i)(\bbenchmark\b\s*\()",
    r"(?i)(\bsleep\b\s*\()",
]

# Patterns XSS
PATTERNS_XSS = [
    r"(?i)<\s*script[^>]*>",
    r"(?i)<\s*img[^>]+onerror\s*=",
    r"(?i)<\s*svg[^>]+onload\s*=",
    r"(?i)javascript\s*:",
    r"(?i)<\s*iframe[^>]*>",
    r"(?i)<\s*body[^>]+onload\s*=",
    r"(?i)<\s*input[^>]+onfocus\s*=",
    r"(?i)onmouseover\s*=",
    r"(?i)onmouseout\s*=",
    r"(?i)onerror\s*=",
    r"(?i)alert\s*\(",
    r"(?i)document\.cookie",
    r"(?i)document\.location",
]

# Patterns path traversal
PATTERNS_TRAVERSAL = [
    r"\.\./",
    r"\.\.\\",
    r"%2e%2e%2f",
    r"%2e%2e/",
    r"\.\.%2f",
    r"%252e%252e%252f",
    r"/etc/passwd",
    r"/etc/shadow",
    r"\\windows\\system32",
    r"/proc/self/",
    r"\.\.%5c",
]

# User-agents suspects
USER_AGENTS_SUSPECTS = [
    "nikto",
    "nmap",
    "sqlmap",
    "dirbuster",
    "gobuster",
    "wfuzz",
    "burp",
    "zap",
    "nessus",
    "openvas",
    "acunetix",
    "w3af",
    "masscan",
    "hydra",
    "metasploit",
]


# ============================================================
# SECTION : Parseurs de logs
# ============================================================

def parser_log_apache(ligne):
    """
    Parse une ligne de log Apache (format combine).

    Args:
        ligne (str): Ligne de log Apache

    Returns:
        dict: Donnees parsees ou None
    """
    # Format Apache combine : IP - - [date] "methode url protocole" code taille "referer" "user-agent"
    pattern = r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) (\S+)" (\d+) (\d+|-) "([^"]*)" "([^"]*)"'
    match = re.match(pattern, ligne)
    if match:
        return {
            "ip": match.group(1),
            "date": match.group(2),
            "methode": match.group(3),
            "url": match.group(4),
            "protocole": match.group(5),
            "code": int(match.group(6)),
            "taille": match.group(7),
            "referer": match.group(8),
            "user_agent": match.group(9),
            "type_log": "apache"
        }
    return None


def parser_log_nginx(ligne):
    """
    Parse une ligne de log Nginx (format combine).

    Args:
        ligne (str): Ligne de log Nginx

    Returns:
        dict: Donnees parsees ou None
    """
    # Format Nginx combine similaire a Apache
    pattern = r'^(\S+) - \S+ \[([^\]]+)\] "(\S+) (\S+) (\S+)" (\d+) (\d+) "([^"]*)" "([^"]*)"'
    match = re.match(pattern, ligne)
    if match:
        return {
            "ip": match.group(1),
            "date": match.group(2),
            "methode": match.group(3),
            "url": match.group(4),
            "protocole": match.group(5),
            "code": int(match.group(6)),
            "taille": match.group(7),
            "referer": match.group(8),
            "user_agent": match.group(9),
            "type_log": "nginx"
        }
    return None


def parser_log_ssh(ligne):
    """
    Parse une ligne de log SSH (syslog).

    Args:
        ligne (str): Ligne de log SSH

    Returns:
        dict: Donnees parsees ou None
    """
    # Format : Mois Jour Heure hote sshd[pid]: message
    pattern = r'^(\w{3}\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sshd\[\d+\]:\s+(.+)$'
    match = re.match(pattern, ligne)
    if match:
        date_str = match.group(1)
        message = match.group(2)
        ip_match = re.search(r'from\s+(\S+)', message)
        utilisateur_match = re.search(r'user\s+(\S+)', message)

        return {
            "date": date_str,
            "message": message,
            "ip": ip_match.group(1) if ip_match else None,
            "utilisateur": utilisateur_match.group(1) if utilisateur_match else None,
            "type_log": "ssh",
            "ligne_originale": ligne
        }
    return None


def detecter_type_log(premiere_ligne):
    """
    Detecte le type de log en analysant la premiere ligne.

    Args:
        premiere_ligne (str): Premiere ligne du fichier

    Returns:
        str: Type de log detecte
    """
    if "sshd" in premiere_ligne:
        return "ssh"
    elif "nginx" in premiere_ligne.lower():
        return "nginx"
    else:
        return "apache"


# ============================================================
# SECTION : Moteur de detection
# ============================================================

def detecter_bruteforce_ssh(entrees_ssh):
    """
    Detecte les tentatives de force brute SSH.

    Args:
        entrees_ssh (list): Liste des entrees SSH parsees

    Returns:
        list: Alertes de force brute detectees
    """
    alertes = []

    # Compter les tentatives echouees par IP
    tentatives_par_ip = defaultdict(list)
    for entree in entrees_ssh:
        if entree.get("ip") and "failed" in entree.get("message", "").lower():
            tentatives_par_ip[entree["ip"]].append(entree)

    seuil = REGLES_DETECTION["bruteforce_ssh"]["seuil"]

    for ip, tentatives in tentatives_par_ip.items():
        if len(tentatives) >= seuil:
            alertes.append({
                "type": "bruteforce_ssh",
                "ip": ip,
                "nombre_tentatives": len(tentatives),
                "gravite": REGLES_DETECTION["bruteforce_ssh"]["gravite"],
                "description": f"Force brute SSH detectee : {len(tentatives)} tentatives echouees depuis {ip}",
                "regle": REGLES_DETECTION["bruteforce_ssh"]["nom"]
            })

    return alertes


def detecter_injection_sql(entrees_http):
    """
    Detecte les tentatives d'injection SQL.

    Args:
        entrees_http (list): Liste des entrees HTTP parsees

    Returns:
        list: Alertes d'injection SQL detectees
    """
    alertes = []

    for entree in entrees_http:
        url = entree.get("url", "")
        for pattern in PATTERNS_SQL:
            if re.search(pattern, url):
                alertes.append({
                    "type": "sql_injection",
                    "ip": entree.get("ip", "Inconnue"),
                    "url": url,
                    "pattern_match": pattern,
                    "gravite": REGLES_DETECTION["sql_injection"]["gravite"],
                    "description": f"Injection SQL suspectee depuis {entree.get('ip', '?')} : {url[:80]}",
                    "regle": REGLES_DETECTION["sql_injection"]["nom"]
                })
                break  # Une seule alerte par entree

    return alertes


def detecter_xss(entrees_http):
    """
    Detecte les tentatives de XSS.

    Args:
        entrees_http (list): Liste des entrees HTTP parsees

    Returns:
        list: Alertes XSS detectees
    """
    alertes = []

    for entree in entrees_http:
        url = entree.get("url", "")
        for pattern in PATTERNS_XSS:
            if re.search(pattern, url):
                alertes.append({
                    "type": "xss",
                    "ip": entree.get("ip", "Inconnue"),
                    "url": url,
                    "pattern_match": pattern,
                    "gravite": REGLES_DETECTION["xss"]["gravite"],
                    "description": f"XSS suspecte depuis {entree.get('ip', '?')} : {url[:80]}",
                    "regle": REGLES_DETECTION["xss"]["nom"]
                })
                break

    return alertes


def detecter_path_traversal(entrees_http):
    """
    Detecte les tentatives de path traversal.

    Args:
        entrees_http (list): Liste des entrees HTTP parsees

    Returns:
        list: Alertes path traversal detectees
    """
    alertes = []

    for entree in entrees_http:
        url = entree.get("url", "")
        for pattern in PATTERNS_TRAVERSAL:
            if re.search(pattern, url, re.IGNORECASE):
                alertes.append({
                    "type": "path_traversal",
                    "ip": entree.get("ip", "Inconnue"),
                    "url": url,
                    "pattern_match": pattern,
                    "gravite": REGLES_DETECTION["path_traversal"]["gravite"],
                    "description": f"Path traversal suspecte depuis {entree.get('ip', '?')} : {url[:80]}",
                    "regle": REGLES_DETECTION["path_traversal"]["nom"]
                })
                break

    return alertes


def detecter_user_agents_suspects(entrees_http):
    """
    Detecte les user-agents suspects.

    Args:
        entrees_http (list): Liste des entrees HTTP parsees

    Returns:
        list: Alertes user-agent suspect
    """
    alertes = []
    ips_vues = set()

    for entree in entrees_http:
        ua = entree.get("user_agent", "").lower()
        ip = entree.get("ip", "")

        for agent_suspect in USER_AGENTS_SUSPECTS:
            if agent_suspect in ua and ip not in ips_vues:
                ips_vues.add(ip)
                alertes.append({
                    "type": "user_agent_suspect",
                    "ip": ip,
                    "user_agent": entree.get("user_agent", ""),
                    "outil_detecte": agent_suspect,
                    "gravite": REGLES_DETECTION["user_agent_suspect"]["gravite"],
                    "description": f"Outil de scan detecte : {agent_suspect} depuis {ip}",
                    "regle": REGLES_DETECTION["user_agent_suspect"]["nom"]
                })
                break

    return alertes


def detecter_scan_ports(entrees_http):
    """
    Detecte les scans de ports en cherchant des requetes sur de nombreux chemins differents.

    Args:
        entrees_http (list): Liste des entrees HTTP parsees

    Returns:
        list: Alertes scan de ports
    """
    alertes = []
    seuil = REGLES_DETECTION["scan_ports"]["seuil"]

    requetes_par_ip = defaultdict(list)
    for entree in entrees_http:
        ip = entree.get("ip", "")
        code = entree.get("code", 200)
        if code == 404:
            requetes_par_ip[ip].append(entree)

    for ip, requetes in requetes_par_ip.items():
        if len(requetes) >= seuil:
            alertes.append({
                "type": "scan_ports",
                "ip": ip,
                "nombre_404": len(requetes),
                "gravite": REGLES_DETECTION["scan_ports"]["gravite"],
                "description": f"Scan de ports/directories detecte : {len(requetes)} erreurs 404 depuis {ip}",
                "regle": REGLES_DETECTION["scan_ports"]["nom"]
            })

    return alertes


# ============================================================
# SECTION : Analyseur principal
# ============================================================

def analyser_fichier_log(chemin_fichier):
    """
    Analyse un fichier de log complet.

    Args:
        chemin_fichier (str): Chemin du fichier de log

    Returns:
        dict: Resultats de l'analyse
    """
    if not os.path.isfile(chemin_fichier):
        print(f"[!] Fichier non trouve : {chemin_fichier}")
        return None

    with open(chemin_fichier, "r", encoding="utf-8", errors="ignore") as f:
        lignes = f.readlines()

    return analyser_lignes_log(lignes)


def analyser_lignes_log(lignes):
    """
    Analyse des lignes de log.

    Args:
        lignes (list): Liste des lignes de log

    Returns:
        dict: Resultats de l'analyse
    """
    print(f"[*] Analyse de {len(lignes)} lignes de log...")

    # Detection du type et parsing
    entrees_ssh = []
    entrees_http = []

    for ligne in lignes:
        ligne = ligne.strip()
        if not ligne:
            continue

        # Tentative de parsing SSH
        entree_ssh = parser_log_ssh(ligne)
        if entree_ssh:
            entrees_ssh.append(entree_ssh)
            continue

        # Tentative de parsing Apache
        entree_apache = parser_log_apache(ligne)
        if entree_apache:
            entrees_http.append(entree_apache)
            continue

        # Tentative de parsing Nginx
        entree_nginx = parser_log_nginx(ligne)
        if entree_nginx:
            entrees_http.append(entree_nginx)
            continue

    print(f"[*] Entrees SSH : {len(entrees_ssh)}")
    print(f"[*] Entrees HTTP : {len(entrees_http)}")

    # Application des regles de detection
    toutes_alertes = []

    if entrees_ssh:
        alertes_bf = detecter_bruteforce_ssh(entrees_ssh)
        toutes_alertes.extend(alertes_bf)
        print(f"[*] Force brute SSH : {len(alertes_bf)} alertes")

    if entrees_http:
        alertes_sql = detecter_injection_sql(entrees_http)
        toutes_alertes.extend(alertes_sql)
        print(f"[*] Injections SQL : {len(alertes_sql)} alertes")

        alertes_xss = detecter_xss(entrees_http)
        toutes_alertes.extend(alertes_xss)
        print(f"[*] XSS : {len(alertes_xss)} alertes")

        alertes_pt = detecter_path_traversal(entrees_http)
        toutes_alertes.extend(alertes_pt)
        print(f"[*] Path traversal : {len(alertes_pt)} alertes")

        alertes_ua = detecter_user_agents_suspects(entrees_http)
        toutes_alertes.extend(alertes_ua)
        print(f"[*] User-agents suspects : {len(alertes_ua)} alertes")

        alertes_scan = detecter_scan_ports(entrees_http)
        toutes_alertes.extend(alertes_scan)
        print(f"[*] Scans de ports : {len(alertes_scan)} alertes")

    return {
        "entrees_ssh": len(entrees_ssh),
        "entrees_http": len(entrees_http),
        "alertes": toutes_alertes,
        "total_alertes": len(toutes_alertes)
    }


# ============================================================
# SECTION : Generateur de logs de demonstration
# ============================================================

def generer_logs_demo():
    """
    Genere des logs simules pour la demonstration.

    Returns:
        list: Lignes de log simulees
    """
    lignes = []

    # IPs pour la simulation
    ips_attaquantes = ["203.0.113.50", "198.51.100.23", "192.0.2.99"]
    ips_legitimes = ["10.0.0.15", "10.0.0.22", "10.0.0.8"]

    # --- Logs SSH : force brute ---
    lignes.append("--- Simulation d'attaques force brute SSH ---")
    for i in range(15):
        ip = ips_attaquantes[0]
        heure = f"{random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d}"
        utilisateur = random.choice(["admin", "root", "test", "ubuntu", "user"])
        lignes.append(
            f"Mar 05 {heure} server sshd[1234{random.randint(0,9)}]: "
            f"Failed password for invalid user {utilisateur} from {ip} port 22 ssh2"
        )

    # --- Logs HTTP : injection SQL ---
    lignes.append("--- Simulation d'injections SQL ---")
    urls_sql = [
        "/login?id=1' OR 1=1--",
        "/search?q=UNION SELECT username,password FROM users--",
        "/user?id=1; DROP TABLE users--",
        "/api/data?filter=' OR '1'='1",
        "/admin?page=1 AND SLEEP(5)--",
    ]
    for url in urls_sql:
        ip = ips_attaquantes[1]
        lignes.append(
            f'{ip} - - [05/Mar/2025:14:30:{random.randint(10,59)} +0100] '
            f'"GET {url} HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'
        )

    # --- Logs HTTP : XSS ---
    lignes.append("--- Simulation d'attaques XSS ---")
    urls_xss = [
        '/search?q=<script>alert("xss")</script>',
        '/comment<svg/onload=alert(1)>',
        '/page?lang=javascript:alert(document.cookie)',
        '/input?val="<img src=x onerror=alert(1)>',
    ]
    for url in urls_xss:
        ip = ips_attaquantes[2]
        lignes.append(
            f'{ip} - - [05/Mar/2025:15:20:{random.randint(10,59)} +0100] '
            f'"GET {url} HTTP/1.1" 200 567 "-" "Mozilla/5.0"'
        )

    # --- Logs HTTP : path traversal ---
    lignes.append("--- Simulation de path traversal ---")
    urls_traversal = [
        "/download?file=../../../etc/passwd",
        "/docs/../../windows/system32/config/sam",
        "/static/%2e%2e%2f%2e%2e%2f/etc/shadow",
        "/images/..%5c..%5c/etc/passwd",
    ]
    for url in urls_traversal:
        ip = ips_attaquantes[0]
        lignes.append(
            f'{ip} - - [05/Mar/2025:16:10:{random.randint(10,59)} +0100] '
            f'"GET {url} HTTP/1.1" 403 0 "-" "curl/7.68.0"'
        )

    # --- Logs HTTP : user-agents suspects ---
    lignes.append("--- Simulation de scans avec outils suspects ---")
    outils = [
        ("Nikto/2.1.6", "/"),
        ("sqlmap/1.5", "/login"),
        ("Nmap NSE", "/nmaplowercheck"),
        ("DirBuster-1.0-RC1", "/admin"),
        ("ZAP", "/zap"),
    ]
    for ua, chemin in outils:
        ip = random.choice(ips_attaquantes)
        lignes.append(
            f'{ip} - - [05/Mar/2025:17:00:{random.randint(10,59)} +0100] '
            f'"GET {chemin} HTTP/1.1" 404 0 "-" "{ua}"'
        )

    # --- Logs HTTP : scan de repertoire (beaucoup de 404) ---
    lignes.append("--- Simulation de scan de repertoire ---")
    chemins_communs = [
        "/admin", "/backup", "/config", "/db", "/env",
        "/.git", "/.env", "/wp-admin", "/phpmyadmin",
        "/api/v1", "/swagger", "/debug", "/test",
        "/console", "/manager", "/.htaccess",
    ]
    for chemin in chemins_communs:
        lignes.append(
            f'{ips_attaquantes[1]} - - [05/Mar/2025:18:30:{random.randint(10,59)} +0100] '
            f'"GET {chemin} HTTP/1.1" 404 0 "-" "Mozilla/5.0"'
        )

    # --- Logs HTTP legitimes ---
    lignes.append("--- Trafic legitime ---")
    pages_legitimes = ["/index.html", "/about", "/contact", "/products", "/blog"]
    for _ in range(10):
        ip = random.choice(ips_legitimes)
        page = random.choice(pages_legitimes)
        lignes.append(
            f'{ip} - - [05/Mar/2025:10:{random.randint(0,59)}:{random.randint(10,59)} +0100] '
            f'"GET {page} HTTP/1.1" 200 {random.randint(500,5000)} "-" "Mozilla/5.0 (Windows NT 10.0)"'
        )

    return lignes


# ============================================================
# SECTION : Rapport HTML
# ============================================================

def generer_rapport_html(resultats, fichier_sortie="rapport_ids.html"):
    """
    Genere un rapport HTML des alertes detectees.

    Args:
        resultats (dict): Resultats de l'analyse
        fichier_sortie (str): Chemin du fichier HTML

    Returns:
        str: Chemin du fichier genere
    """
    date_str = datetime.now().strftime("%d/%m/%Y a %H:%M:%S")

    alertes = resultats.get("alertes", [])
    stats_gravite = {"CRITIQUE": 0, "ELEVEE": 0, "MOYENNE": 0, "FAIBLE": 0}
    stats_type = defaultdict(int)

    for alerte in alertes:
        gravite = alerte.get("gravite", "FAIBLE")
        if gravite in stats_gravite:
            stats_gravite[gravite] += 1
        stats_type[alerte.get("type", "inconnu")] += 1

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Rapport LogIDS Detector</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: #0d1117; color: #c9d1d9; line-height: 1.6;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        header {{
            background: linear-gradient(135deg, #1a1f2e 0%, #2d333b 100%);
            padding: 30px; border-radius: 10px; margin-bottom: 30px;
            border: 1px solid #30363d;
        }}
        header h1 {{ color: #f85149; font-size: 2em; margin-bottom: 10px; }}
        header p {{ color: #8b949e; }}
        .stats-grid {{
            display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px; margin-bottom: 30px;
        }}
        .stat-card {{
            background: #161b22; padding: 20px; border-radius: 8px;
            border: 1px solid #30363d; text-align: center;
        }}
        .stat-card h3 {{ font-size: 0.85em; color: #8b949e; margin-bottom: 10px; }}
        .stat-card .number {{ font-size: 2.2em; font-weight: bold; }}
        .critique {{ color: #f85149; }}
        .elevee {{ color: #d29922; }}
        .moyenne {{ color: #58a6ff; }}
        .faible {{ color: #3fb950; }}
        .info {{ color: #8b949e; }}
        table {{
            width: 100%; border-collapse: collapse; margin-bottom: 20px;
            background: #161b22; border-radius: 8px; overflow: hidden;
            border: 1px solid #30363d;
        }}
        th {{
            background: #1c2128; padding: 12px 15px; text-align: left;
            color: #58a6ff; border-bottom: 2px solid #30363d;
        }}
        td {{ padding: 10px 15px; border-bottom: 1px solid #21262d; }}
        tr:hover {{ background: #1c2128; }}
        .badge {{
            padding: 3px 10px; border-radius: 12px;
            font-size: 0.8em; font-weight: bold;
        }}
        .badge-critique {{ background: #3d1a1a; color: #f85149; border: 1px solid #f85149; }}
        .badge-elevee {{ background: #3d2e00; color: #d29922; border: 1px solid #d29922; }}
        .badge-moyenne {{ background: #1a2d3d; color: #58a6ff; border: 1px solid #58a6ff; }}
        .badge-faible {{ background: #1a3d1a; color: #3fb950; border: 1px solid #3fb950; }}
        footer {{
            text-align: center; padding: 20px; color: #484f58;
            font-size: 0.85em; margin-top: 30px; border-top: 1px solid #21262d;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Rapport LogIDS Detector</h1>
            <p>Date de l'analyse : {date_str}</p>
            <p>Auteur : Jamein N. Dietrich A.</p>
        </header>

        <div class="stats-grid">
            <div class="stat-card">
                <h3>Total alertes</h3>
                <div class="number info">{len(alertes)}</div>
            </div>
            <div class="stat-card">
                <h3>Critique</h3>
                <div class="number critique">{stats_gravite["CRITIQUE"]}</div>
            </div>
            <div class="stat-card">
                <h3>Elevee</h3>
                <div class="number elevee">{stats_gravite["ELEVEE"]}</div>
            </div>
            <div class="stat-card">
                <h3>Moyenne</h3>
                <div class="number moyenne">{stats_gravite["MOYENNE"]}</div>
            </div>
            <div class="stat-card">
                <h3>Faible</h3>
                <div class="number faible">{stats_gravite["FAIBLE"]}</div>
            </div>
        </div>

        <h2 style="color: #c9d1d9; margin-bottom: 15px;">Detail des alertes</h2>
        <table>
            <thead>
                <tr>
                    <th>Type</th>
                    <th>IP source</th>
                    <th>Gravite</th>
                    <th>Description</th>
                </tr>
            </thead>
            <tbody>
"""

    for alerte in alertes:
        gravite = alerte.get("gravite", "FAIBLE")
        badge_class = gravite.lower()
        html += f"""                <tr>
                    <td>{alerte.get("type", "N/A")}</td>
                    <td>{alerte.get("ip", "N/A")}</td>
                    <td><span class="badge badge-{badge_class}">{gravite}</span></td>
                    <td>{alerte.get("description", "")}</td>
                </tr>
"""

    html += """            </tbody>
        </table>
"""

    if stats_type:
        html += """        <h2 style="color: #c9d1d9; margin-bottom: 15px;">Statistiques par type d'alerte</h2>
        <table>
            <thead>
                <tr><th>Type d'alerte</th><th>Nombre</th></tr>
            </thead>
            <tbody>
"""
        for type_alerte, nombre in sorted(stats_type.items(), key=lambda x: -x[1]):
            html += f"""                <tr>
                    <td>{type_alerte}</td>
                    <td>{nombre}</td>
                </tr>
"""
        html += """            </tbody>
        </table>
"""

    html += f"""
        <footer>
            <p>LogIDS Detector - Rapport genere le {date_str}</p>
            <p>Auteur : Jamein N. Dietrich A. | Projet educatif en cyberscurite</p>
        </footer>
    </div>
</body>
</html>
"""

    with open(fichier_sortie, "w", encoding="utf-8") as f:
        f.write(html)

    return fichier_sortie


# ============================================================
# SECTION : Affichage des regles
# ============================================================

def afficher_regles():
    """Affiche les regles de detection configurees."""
    print(f"\n{'='*65}")
    print(f"  Regles de detection LogIDS")
    print(f"{'='*65}")

    for cle, regle in REGLES_DETECTION.items():
        print(f"\n  [{cle}]")
        print(f"  Nom         : {regle['nom']}")
        print(f"  Description : {regle['description']}")
        print(f"  Gravite     : {regle['gravite']}")
        if "seuil" in regle:
            print(f"  Seuil       : {regle['seuil']}")
        if "fenetre_temps" in regle:
            print(f"  Fenetre     : {regle['fenetre_temps']} secondes")

    print(f"\n{'='*65}")


# ============================================================
# SECTION : Interface CLI
# ============================================================

def main():
    """Point d'entree principal du programme."""
    parser = argparse.ArgumentParser(
        description="LogIDS Detector - Systeme de detection d'intrusion base sur les logs",
        epilog="Auteur : Jamein N. Dietrich A. | Usage educatif uniquement"
    )

    parser.add_argument(
        "-f", "--fichier",
        type=str,
        default=None,
        help="Fichier de log a analyser"
    )

    parser.add_argument(
        "-d", "--demo",
        action="store_true",
        help="Executer en mode demonstration avec logs simules"
    )

    parser.add_argument(
        "-o", "--output",
        type=str,
        default=None,
        help="Fichier de sortie pour le rapport HTML"
    )

    parser.add_argument(
        "-r", "--regles",
        action="store_true",
        help="Afficher les regles de detection"
    )

    args = parser.parse_args()

    if args.regles:
        afficher_regles()
        return

    if args.demo:
        print("[*] Mode demonstration - Generation de logs simules...")
        lignes = generer_logs_demo()
        resultats = analyser_lignes_log(lignes)
    elif args.fichier:
        resultats = analyser_fichier_log(args.fichier)
        if resultats is None:
            return
    else:
        parser.print_help()
        print("\n[!] Specifiez un fichier (-f) ou le mode demo (-d)")
        return

    # Affichage des resultats
    print(f"\n{'='*55}")
    print(f"  RESULTATS DE L'ANALYSE")
    print(f"{'='*55}")
    print(f"  Entrees SSH  : {resultats['entrees_ssh']}")
    print(f"  Entrees HTTP : {resultats['entrees_http']}")
    print(f"  Total alertes : {resultats['total_alertes']}")

    if resultats["alertes"]:
        print(f"\n  --- Alertes detectees ---")
        for i, alerte in enumerate(resultats["alertes"], 1):
            gravite = alerte.get("gravite", "FAIBLE")
            print(f"  {i}. [{gravite}] {alerte.get('description', '')}")

    # Generation du rapport HTML
    if args.output:
        fichier_rapport = args.output
    else:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        fichier_rapport = f"rapport_ids_{timestamp}.html"

    chemin = generer_rapport_html(resultats, fichier_rapport)
    print(f"\n[*] Rapport HTML genere : {chemin}")


if __name__ == "__main__":
    main()
