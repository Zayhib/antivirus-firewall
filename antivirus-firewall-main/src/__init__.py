"""
Package CyberSec Antivirus + Firewall
Projet académique de cybersécurité - 3GLD

Ce package contient tous les modules du système de sécurité :
- antivirus: Scanner de malwares par signatures MD5
- firewall: Moniteur et blocage de trafic réseau 
- logger: Système de logs centralisé et coloré
- utils: Fonctions utilitaires communes
- main: Interface CLI principale
"""

__version__ = '1.0.0'

# Imports principaux pour faciliter l'utilisation du package
from .antivirus import AntivirusScanner, ScanResult, SignatureDatabase
from .firewall import FirewallMonitor, NetworkConnection, BlockList  
from .logger import init_logging, get_logger, log_security_event
from .utils import (
    calculate_md5_hash,
    is_valid_ip, 
    is_private_ip,
    load_json_file,
    save_json_file,
    format_file_size
)

__all__ = [
    # Classes principales
    'AntivirusScanner',
    'FirewallMonitor', 
    'ScanResult',
    'NetworkConnection',
    'SignatureDatabase',
    'BlockList',
    
    # Fonctions de logging
    'init_logging',
    'get_logger', 
    'log_security_event',
    
    # Utilitaires
    'calculate_md5_hash',
    'is_valid_ip',
    'is_private_ip',
    'load_json_file',
    'save_json_file',
    'format_file_size'
]