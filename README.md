# LogIDS Detector - Systeme de detection d'intrusion base sur les logs

Auteur : Jamein N. Dietrich A.
Contexte : Projet personnel en cyberscurite - Systeme de detection d'intrusion base sur l'analyse de logs

## Description

LogIDS Detector est un systeme de detection d'intrusion (IDS) educatif qui analyse les fichiers de logs pour identifier des activites suspectes. Il supporte les logs Apache, Nginx et SSH, et utilise des regles de detection pour identifier differentes categories d'attaques.

Fonctionnalites principales :
- Parseur de logs Apache, Nginx et SSH
- Detection d'attaques par force brute SSH
- Detection de scans de ports et de repertoires
- Detection d'injections SQL dans les requetes HTTP
- Detection d'attaques XSS (Cross-Site Scripting)
- Detection de path traversal
- Detection de user-agents suspects (outils de scan)
- Generation de rapports HTML detailles
- Mode demonstration avec logs simules
- Affichage des regles de detection

## Competences cyberscurite demontrees

| Competence | Description |
|---|---|
| Analyse de logs | Parsing et interpretation de logs systeme |
| Detection d'intrusion | Identification d'activites suspectes |
| Forensique | Analyse post-incident des traces |
| Pattern matching | Utilisation d'expressions regulieres pour la detection |
| Reporting | Generation de rapports de securite |
| Reactivite | Comprehension des vecteurs d'attaque courants |

## Installation

```bash
git clone <url-du-depot>
cd logids-detector
pip install -r requirements.txt
```

## Utilisation

Mode demonstration avec logs simules :
```bash
python3 logids.py --demo
```

Analyser un fichier de log :
```bash
python3 logids.py -f /var/log/auth.log
python3 logids.py -f /var/log/apache2/access.log
```

Generer un rapport HTML :
```bash
python3 logids.py --demo -o rapport_ids.html
```

Afficher les regles de detection :
```bash
python3 logids.py --regles
```

## Structure du projet

```
logids-detector/
  |-- logids.py           # Script principal avec toutes les fonctionnalites
  |-- requirements.txt    # Dependances Python
  |-- README.md           # Documentation du projet
```

## Avertissement ethique

Cet outil est strictement destine a un usage educatif. L'analyse de logs sur des systemes sans autorisation est illegale. Les modeles de detection presents sont simplifies a des fins pedagogiques et ne remplacent pas un systeme IDS professionnel. L'auteur decline toute responsabilite quant a l'utilisation abusive de cet outil.

## Licence

MIT License
