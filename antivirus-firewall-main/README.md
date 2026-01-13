# 🛡️ Cybersécurité : Antivirus & Pare-feu

> **Projet académique 3GLD - Sécurité des Systèmes**  
> **Étudiants :** BENKAMOUN-BATAL-CHERQAOUI 
> **Enseignant :** Khalid BOUKHDIR

## 📋 Introduction

Ce projet constitue une solution complète de cybersécurité conçue dans un cadre académique. Il combine un moteur antivirus intelligent et un système de pare-feu supervisé, le tout accompagné d'un module d'analyse avancé pour évaluer les performances et les menaces.

**Outils principaux :**
- 🦠 **Antivirus** par signatures MD5 avec analyse heuristique
- 🔥 **Pare-feu** avec liste de blocage IP et surveillance réseau
- 📊 **Analytics** générant des rapports visuels et des recommandations

---

## 🚀 Pour commencer rapidement

### Prérequis
- Python 3.8 ou supérieur installé
- Droits d'écriture dans le dossier du projet

### Installation et premier test

```bash
# 1. Installer les dépendances
pip install -r requirements.txt

# 2. Tester la détection avec un fichier EICAR (standard de test)
python -m src.main test

# 3. Lancer un premier scan
python -m src.main scan ./documents

# 4. Générer un rapport d'analyse complet
python -m src.main analytics
```

> ⚠️ **Important pour les tests EICAR** :  
> Assurez-vous de travailler dans un environnement isolé (machine virtuelle, sandbox) ou d'avoir désactivé votre antivirus principal (Windows Defender, etc.). Les antivirus commerciaux peuvent supprimer automatiquement le fichier de test, ce qui fausserait les résultats.

---

## ✨ Fonctionnalités principales

### 🦠 Module Antivirus
- **Détection par signatures** : Base de signatures MD5 personnalisable (`data/signatures.txt`)
- **Scan récursif et rapide** : Parallélisation pour analyser des dossiers entiers
- **Quarantaine automatique** : Isolement des fichiers détectés comme malveillants
- **Analyse heuristique** : Détection de comportements suspects (extensions anormales, tailles inhabituelles)
- **Support complet du test EICAR** : Validation du bon fonctionnement

### 🔥 Module Pare-feu
- **Surveillance réseau** : Simulation ou écoute réelle des connexions
- **Gestion de listes de blocage** : Blocage par IP, plage CIDR ou motifs
- **Journalisation détaillée** : Toutes les tentatives de connexion sont loggées
- **Statistiques en temps réel** : Visualisation du trafic réseau autorisé ou bloqué

### 📈 Module Analytics & Dashboard
- **Graphiques de performance** : Évolution de la vitesse de scan et du nombre de fichiers traités
- **Analyse des menaces** : Répartition des types de malware et extensions infectées
- **Recommandations priorisées** : Suggestions d'amélioration classées par criticité
- **Rapports HTML exportables** : Intégration de graphiques interactifs (Chart.js) et visualisations

### 🖥️ Interfaces utilisateur
- **CLI classique** : Commandes rapides pour l'automatisation (`scan`, `monitor`, `logs`, etc.)
- **Mode interactif** : Menu de navigation intuitif avec couleurs et progression visuelle
- **Dashboard terminal** : Métriques système (CPU, mémoire, activité) et graphiques ASCII
- **Notifications desktop** : Alertes cross-platform (Windows/Linux/macOS) pour les détections

---

## 📁 Structure du projet

```
antivirus-firewall/
├── src/                          # Code source principal
│   ├── main.py                   # Point d'entrée CLI
│   ├── antivirus.py              # Cœur de l'antivirus
│   ├── firewall.py               # Cœur du pare-feu
│   ├── analytics.py              # Analyse et recommandations
│   ├── dashboard.py              # Visualisation temps réel
│   ├── notifications.py          # Alertes système
│   └── utils.py, logger.py...    # Modules utilitaires
├── data/                         # Bases de données
│   ├── signatures.txt            # Signatures MD5 (hash:nom)
│   └── blocklist.json            # IPs et réseaux bloqués
├── analytics/                    # Rapports générés (auto)
│   ├── analytics_report.html     # Rapport HTML complet
│   └── performance_chart.png     # Graphiques matplotlib
├── logs/                         # Journaux d'activité
├── quarantine/                   # Fichiers isolés
├── tests/                        # Suite de tests
├── config.json                   # Configuration centrale
└── requirements.txt              # Dépendances Python
```

---

## 🛠️ Utilisation avancée

### Commandes CLI essentielles

```bash
# Scanner un répertoire (avec barre de progression)
python -m src.main scan /chemin/du/dossier -v

# Surveiller le réseau pendant 2 minutes
python -m src.main monitor --duration 120

# Bloquer une IP suspecte
python -m src.main add-ip 203.0.113.45 --reason "Scan de ports"

# Consulter les logs récents
python -m src.main logs --lines 20 --type antivirus

# Lancer le menu interactif (recommandé pour débuter)
python -m src.main interactive
```

### Personnalisation

**Ajouter vos propres signatures** :  
Éditez le fichier `data/signatures.txt` au format :
```
hash_md5_du_fichier:Nom_du_Malware
44d88612fea8a8f36de82e1278abb02f:EICAR-TEST-FILE
```

**Configurer le pare-feu** :  
Modifiez `data/blocklist.json` pour ajouter des IPs, réseaux (CIDR) ou même des noms de domaine.

**Adapter les paramètres** :  
Le fichier `config.json` contrôle tous les aspects : taille maximale des fichiers analysés, extensions exclues, durée du monitoring, etc.

---

## 📊 Exemple de rapport Analytics

Après avoir effectué plusieurs scans, générez un rapport complet :

```bash
python -m src.main analytics
```

Le module produira :
1. **Un résumé statistique** : fichiers scannés, menaces trouvées, vitesse moyenne
2. **Des graphiques** : performance, distribution des menaces, timeline des détections
3. **Des recommandations classées** :
   - 🔴 **CRITIQUE** : Actions urgentes (ex: nombreux malwares détectés)
   - 🟠 **ÉLEVÉE** : Améliorations importantes (ex: signatures obsolètes)
   - 🟡 **MOYENNE** : Optimisations (ex: automatiser les scans)
   - 🟢 **FAIBLE** : Bonnes pratiques

Un rapport HTML interactif est généré dans `analytics/analytics_report.html`.

---

## 🧪 Validation et tests

Le projet inclut une suite de tests pour garantir sa fiabilité :

```bash
# Lancer tous les tests (6 tests principaux)
pytest test_validation.py -v

# Tester spécifiquement la détection EICAR
python -m src.main test

# Vérifier la couverture de code
pytest --cov=src tests/
```

**Tests de validation (6/6 passants) :**
- ✅ Détection du fichier EICAR standard
- ✅ Aucun faux positif sur fichiers propres
- ✅ Gestion robuste des erreurs (fichiers corrompus, inexistants)
- ✅ Performance minimale garantie (>30 fichiers/seconde)
- ✅ Workflow complet (scan → détection → quarantaine → rapport)

---

## 🔧 Pour les développeurs

### Architecture modulaire

Le système est conçu en couches séparées :

1. **Couche Interface** : CLI (`main.py`), menu interactif, export HTML
2. **Couche Services** : Logging, notifications, dashboard
3. **Couche Sécurité** : Moteurs antivirus & pare-feu
4. **Couche Données** : Configurations, signatures, logs

### Ajouter une nouvelle fonctionnalité

1. Créez un module dans `src/` ou étendez un module existant
2. Ajoutez des tests unitaires dans `tests/`
3. Documentez avec des docstrings (format Google)
4. Mettez à jour la CLI (`main.py`) si nécessaire
5. Vérifiez la compatibilité cross-platform

### Standards de code
- **Style** : PEP 8 (avec `black` pour le formatage)
- **Documentation** : Docstrings pour toutes les fonctions publiques
- **Tests** : Une fonction de test par fonctionnalité
- **Gestion des erreurs** : Try/except avec log approprié

---

## ❓ Questions fréquentes

**Q : Ce projet fonctionne-t-il sur macOS ou Linux ?**  
R : Oui, l'ensemble des fonctionnalités est cross-platform. Le pare-feu utilise un mode simulation sur les systèmes non-Windows pour fonctionner sans privilèges administrateur.

**Q : Puis-je l'utiliser comme véritable antivirus ?**  
R : C'est un projet académique. Bien que fonctionnel, il ne remplace pas une solution commerciale. Il est parfait pour apprendre et tester des concepts.

**Q : Comment restaurer un fichier mis en quarantaine par erreur ?**  
R : Les fichiers sont déplacés (pas supprimés) dans le dossier `quarantine/`. Vous pouvez les y retrouver et les déplacer manuellement.

**Q : Les notifications ne s'affichent pas sur mon système.**  
R : Installez les dépendances optionnelles : `pip install win10toast plyer`. Sur Linux, assurez-vous que votre gestionnaire de bureau supporte les notifications.

**Q : Le scan est très lent sur un grand dossier.**  
R : Augmentez le nombre de workers dans `config.json` ou excluez certaines extensions (`.tmp`, `.log`, etc.) pour accélérer.

---

## 📄 Licence

Ce projet est distribué sous licence **MIT**. Il est destiné à un usage éducatif et académique.

**Remerciements :**  
- À l'**équipe EICAR** pour le fichier de test standardisé
- À la **communauté Python** pour les bibliothèques utilisées
- Au **professeur Boukhdir** pour l'encadrement pédagogique

---
