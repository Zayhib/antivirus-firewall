#!/usr/bin/env python3
"""
Script d'installation et de configuration
CyberSec Antivirus + Firewall

Ce script configure automatiquement l'environnement pour le projet
de cybersécurité académique.

Fonctionnalités:
- Vérification des prérequis Python
- Installation des dépendances
- Validation de la configuration
- Test de base du système
- Génération de la documentation

Usage:
    python setup.py [--install] [--test] [--docs]
"""

import argparse
import os
import sys
import subprocess
import json
from pathlib import Path


def check_python_version():
    """Vérifie la version de Python."""
    if sys.version_info < (3, 8):
        print("❌ Python 3.8+ requis. Version actuelle:", sys.version)
        return False
    
    print(f"✅ Python {sys.version.split()[0]} détecté")
    return True


def install_dependencies():
    """Installe les dépendances du projet."""
    print("\n🔧 Installation des dépendances...")
    
    requirements = [
        "colorama>=0.4.4",
        "tqdm>=4.64.0", 
        "pytest>=7.0.0",
        "pytest-cov>=4.0.0"
    ]
    
    for package in requirements:
        try:
            subprocess.check_call([
                sys.executable, "-m", "pip", "install", package
            ], stdout=subprocess.DEVNULL)
            print(f"✅ {package}")
        except subprocess.CalledProcessError:
            print(f"❌ Échec installation {package}")
            return False
    
    return True


def create_directories():
    """Crée les répertoires nécessaires."""
    print("\n📁 Création des répertoires...")
    
    directories = ['logs', 'quarantine', 'data', 'docs', 'tests']
    
    for directory in directories:
        Path(directory).mkdir(exist_ok=True)
        print(f"✅ {directory}/")
    
    return True


def validate_configuration():
    """Valide le fichier de configuration."""
    print("\n⚙️ Validation de la configuration...")
    
    config_file = 'config.json'
    
    if not os.path.exists(config_file):
        print(f"❌ Fichier {config_file} non trouvé")
        return False
    
    try:
        with open(config_file, 'r', encoding='utf-8') as f:
            config = json.load(f)
        
        # Vérifier les sections requises
        required_sections = ['antivirus', 'firewall', 'logging', 'general']
        
        for section in required_sections:
            if section in config:
                print(f"✅ Section '{section}' présente")
            else:
                print(f"❌ Section '{section}' manquante")
                return False
        
        return True
        
    except json.JSONDecodeError as e:
        print(f"❌ Erreur parsing JSON: {e}")
        return False


def check_data_files():
    """Vérifie les fichiers de données."""
    print("\n📋 Vérification des fichiers de données...")
    
    data_files = {
        'data/signatures.txt': 'Signatures antivirus',
        'data/blocklist.json': 'Liste de blocage firewall'
    }
    
    all_present = True
    
    for file_path, description in data_files.items():
        if os.path.exists(file_path):
            size = os.path.getsize(file_path)
            print(f"✅ {description}: {file_path} ({size} bytes)")
        else:
            print(f"❌ {description}: {file_path} manquant")
            all_present = False
    
    return all_present


def run_basic_tests():
    """Lance des tests de base."""
    print("\n🧪 Tests de base du système...")
    
    # Test d'import des modules
    try:
        sys.path.insert(0, 'src')
        
        from src.antivirus import AntivirusScanner
        from src.firewall import FirewallMonitor  
        from src.logger import init_logging
        from src.utils import is_valid_ip, calculate_md5_hash
        
        print("✅ Tous les modules importés avec succès")
        
        # Test basique antivirus
        with open('config.json', 'r') as f:
            config = json.load(f)
        
        init_logging(config)
        antivirus = AntivirusScanner(config)
        
        sig_count = antivirus.signature_db.get_signature_count()
        print(f"✅ Antivirus: {sig_count} signatures chargées")
        
        # Test basique firewall
        firewall = FirewallMonitor(config)
        stats = firewall.get_statistics()
        print(f"✅ Firewall: {stats['blocklist_stats']['total_entries']} règles")
        
        # Test utilitaires
        assert is_valid_ip("192.168.1.1") == True
        assert is_valid_ip("invalid.ip") == False
        print("✅ Fonctions utilitaires opérationnelles")
        
        return True
        
    except Exception as e:
        print(f"❌ Erreur lors des tests: {e}")
        return False


def generate_documentation():
    """Génère la documentation automatique."""
    print("\n📚 Génération de la documentation...")
    
    try:
        # Générer documentation des modules avec pydoc
        modules = ['src.antivirus', 'src.firewall', 'src.logger', 'src.utils']
        
        for module in modules:
            try:
                subprocess.run([
                    sys.executable, "-m", "pydoc", "-w", module
                ], check=True, capture_output=True)
            except subprocess.CalledProcessError:
                pass  # Ignore si pydoc échoue
        
        print("✅ Documentation générée")
        return True
        
    except Exception as e:
        print(f"❌ Erreur génération docs: {e}")
        return False


def show_usage_examples():
    """Affiche des exemples d'utilisation."""
    print("\n🎯 EXEMPLES D'UTILISATION")
    print("=" * 50)
    
    examples = [
        ("Scanner un répertoire", "python -m src.main scan ./documents"),
        ("Monitoring firewall 60s", "python -m src.main monitor --duration 60"),
        ("Bloquer une IP", "python -m src.main add-ip 192.168.1.100"),
        ("Test EICAR", "python -m src.main test"),
        ("Voir les logs", "python -m src.main logs --lines 20"),
        ("Démonstration complète", "python demo.py"),
        ("Tests unitaires", "pytest tests/ -v"),
        ("Statut système", "python -m src.main status")
    ]
    
    for description, command in examples:
        print(f"• {description:20}: {command}")
    
    print("\n📖 Consultez README.md pour la documentation complète")


def main():
    """Fonction principale de setup."""
    parser = argparse.ArgumentParser(
        description='Configuration du projet CyberSec Antivirus + Firewall'
    )
    
    parser.add_argument('--install', action='store_true',
                       help='Installer les dépendances')
    parser.add_argument('--test', action='store_true',
                       help='Lancer les tests de validation')
    parser.add_argument('--docs', action='store_true',
                       help='Générer la documentation')
    parser.add_argument('--all', action='store_true',
                       help='Tout faire (install + test + docs)')
    
    args = parser.parse_args()
    
    print("🛡️ SETUP CYBERSEC ANTIVIRUS + FIREWALL 🔥")
    print("=" * 50)
    
    success = True
    
    # Vérifications de base
    if not check_python_version():
        success = False
    
    if not create_directories():
        success = False
    
    if not validate_configuration():
        success = False
    
    if not check_data_files():
        success = False
    
    # Actions optionnelles
    if args.install or args.all:
        if not install_dependencies():
            success = False
    
    if args.test or args.all:
        if not run_basic_tests():
            success = False
    
    if args.docs or args.all:
        if not generate_documentation():
            success = False
    
    # Si aucune action spécifique, faire les vérifications de base
    if not any([args.install, args.test, args.docs, args.all]):
        run_basic_tests()
    
    print("\n" + "=" * 50)
    
    if success:
        print("✅ CONFIGURATION TERMINÉE AVEC SUCCÈS!")
        show_usage_examples()
    else:
        print("❌ ERREURS DÉTECTÉES PENDANT LA CONFIGURATION")
        print("Corrigez les problèmes et relancez le setup.")
        return 1
    
    return 0


if __name__ == '__main__':
    sys.exit(main())