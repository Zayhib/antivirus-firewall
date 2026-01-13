"""
Module de logging pour le système Antivirus + Firewall
Fournit un système de logs colorés et structurés en JSON

Ce module centralise la gestion des logs pour maintenir une cohérence
à travers tout le projet. Il supporte :
- Logs colorés dans la console
- Export JSON pour analyse automatisée  
- Rotation automatique des fichiers de logs
- Différents niveaux de verbosité
"""

import json
import logging
import logging.handlers
import os
import sys
from datetime import datetime
from typing import Dict, Any, Optional

try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)  # Auto-reset des couleurs après chaque print
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    # Définir des constantes vides pour éviter les erreurs
    class _DummyColor:
        RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = WHITE = ""
        RESET = ""
    Fore = Back = Style = _DummyColor()


class ColoredFormatter(logging.Formatter):
    """
    Formatter personnalisé qui ajoute des couleurs aux logs selon leur niveau.
    Améliore la lisibilité lors du développement et debug.
    """
    
    # Mapping des niveaux de log vers les couleurs
    COLORS = {
        'DEBUG': Fore.BLUE,
        'INFO': Fore.GREEN, 
        'WARNING': Fore.YELLOW,
        'ERROR': Fore.RED,
        'CRITICAL': Fore.MAGENTA + Style.BRIGHT
    } if COLORAMA_AVAILABLE else {}

    def format(self, record: logging.LogRecord) -> str:
        """
        Formate un enregistrement de log avec les couleurs appropriées.
        
        Args:
            record: L'enregistrement de log à formater
            
        Returns:
            str: Le message formaté avec couleurs si disponibles
        """
        if COLORAMA_AVAILABLE and record.levelname in self.COLORS:
            # Ajouter la couleur au début du niveau
            record.levelname = f"{self.COLORS[record.levelname]}{record.levelname}{Style.RESET_ALL}"
        
        return super().format(record)


class SecurityLogger:
    """
    Gestionnaire centralisé des logs pour le projet de cybersécurité.
    
    Cette classe encapsule la configuration des loggers pour les différents
    modules (antivirus, firewall, etc.) et fournit des méthodes pour
    enregistrer des événements structurés.
    
    Fonctionnalités:
    - Logs formatés JSON pour analyse automatisée
    - Console colorée pour développement
    - Rotation automatique des fichiers
    - Niveaux de log configurables
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialise le système de logging.
        
        Args:
            config: Configuration issue du fichier config.json
        """
        self.config = config.get('logging', {})
        self.loggers: Dict[str, logging.Logger] = {}
        self._setup_base_logging()
    
    def _setup_base_logging(self) -> None:
        """Configure les paramètres de base du système de logging."""
        # Niveau de log global
        level_name = self.config.get('level', 'INFO')
        level = getattr(logging, level_name.upper(), logging.INFO)
        
        # Configuration du logger racine
        logging.basicConfig(
            level=level,
            format=self.config.get('format', 
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'),
            datefmt='%Y-%m-%d %H:%M:%S'
        )
    
    def get_logger(self, name: str, log_file: Optional[str] = None) -> logging.Logger:
        """
        Récupère ou crée un logger avec configuration personnalisée.
        
        Args:
            name: Nom du logger (ex: 'antivirus', 'firewall')
            log_file: Chemin du fichier de log spécifique (optionnel)
            
        Returns:
            logging.Logger: Instance configurée du logger
        """
        if name in self.loggers:
            return self.loggers[name]
        
        # Créer un nouveau logger
        logger = logging.getLogger(name)
        logger.setLevel(getattr(logging, self.config.get('level', 'INFO').upper()))
        
        # Éviter la duplication des handlers
        logger.handlers.clear()
        
        # Handler pour la console avec couleurs
        if self.config.get('console_colors', True):
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setFormatter(ColoredFormatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            ))
            logger.addHandler(console_handler)
        
        # Handler pour fichier avec rotation si spécifié
        if log_file:
            # Créer le répertoire des logs s'il n'existe pas
            os.makedirs(os.path.dirname(log_file), exist_ok=True)
            
            file_handler = logging.handlers.RotatingFileHandler(
                log_file,
                maxBytes=self.config.get('max_log_size', 10 * 1024 * 1024),  # 10MB par défaut
                backupCount=self.config.get('backup_count', 3),
                encoding='utf-8'
            )
            
            file_handler.setFormatter(logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            ))
            logger.addHandler(file_handler)
        
        self.loggers[name] = logger
        return logger
    
    def log_security_event(self, logger_name: str, event_type: str, 
                          details: Dict[str, Any], level: str = 'INFO') -> None:
        """
        Enregistre un événement de sécurité au format JSON structuré.
        
        Cette méthode est cruciale pour l'analyse forensique et la corrélation
        d'événements. Le format JSON permet un traitement automatisé.
        
        Args:
            logger_name: Nom du logger à utiliser
            event_type: Type d'événement (SCAN, DETECTION, BLOCK, etc.)
            details: Dictionnaire avec les détails de l'événement
            level: Niveau de log ('DEBUG', 'INFO', 'WARNING', 'ERROR')
        """
        logger = self.get_logger(logger_name)
        
        # Structure standardisée pour les événements de sécurité
        security_event = {
            'timestamp': datetime.now().isoformat(),
            'event_type': event_type,
            'details': details,
            'severity': level
        }
        
        # Enregistrer en format JSON pour faciliter le parsing
        log_message = f"SECURITY_EVENT: {json.dumps(security_event, ensure_ascii=False)}"
        
        # Router vers le bon niveau de log
        log_level = getattr(logging, level.upper(), logging.INFO)
        logger.log(log_level, log_message)
    
    def log_antivirus_scan(self, file_path: str, file_hash: str, 
                          is_infected: bool, signature_matched: str = None) -> None:
        """
        Log spécialisé pour les scans antivirus.
        
        Args:
            file_path: Chemin du fichier scanné
            file_hash: Hash MD5 du fichier
            is_infected: True si le fichier est infecté
            signature_matched: Signature qui a matché (si infecté)
        """
        details = {
            'file_path': file_path,
            'file_hash': file_hash,
            'is_infected': is_infected,
            'signature_matched': signature_matched,
            'file_size': self._get_file_size(file_path)
        }
        
        level = 'WARNING' if is_infected else 'INFO'
        event_type = 'MALWARE_DETECTED' if is_infected else 'FILE_SCANNED'
        
        self.log_security_event('antivirus', event_type, details, level)
    
    def log_firewall_block(self, source_ip: str, destination_port: int, 
                          protocol: str = 'TCP', reason: str = 'BLOCKED_IP') -> None:
        """
        Log spécialisé pour le blocage firewall.
        
        Args:
            source_ip: IP source bloquée
            destination_port: Port de destination
            protocol: Protocole (TCP/UDP)
            reason: Raison du blocage
        """
        details = {
            'source_ip': source_ip,
            'destination_port': destination_port,
            'protocol': protocol,
            'reason': reason
        }
        
        self.log_security_event('firewall', 'CONNECTION_BLOCKED', details, 'WARNING')
    
    def _get_file_size(self, file_path: str) -> int:
        """
        Obtient la taille d'un fichier de manière sécurisée.
        
        Args:
            file_path: Chemin vers le fichier
            
        Returns:
            int: Taille en bytes, 0 si erreur
        """
        try:
            return os.path.getsize(file_path)
        except (OSError, IOError):
            return 0


# Instance globale pour faciliter l'utilisation dans tout le projet
# Sera initialisée par le module principal avec la config
_security_logger: Optional[SecurityLogger] = None

def init_logging(config: Dict[str, Any]) -> SecurityLogger:
    """
    Initialise le système de logging global.
    
    Args:
        config: Configuration complète du projet
        
    Returns:
        SecurityLogger: Instance configurée du gestionnaire de logs
    """
    global _security_logger
    _security_logger = SecurityLogger(config)
    return _security_logger

def get_logger(name: str, log_file: Optional[str] = None) -> logging.Logger:
    """
    Fonction helper pour récupérer un logger.
    
    Args:
        name: Nom du logger
        log_file: Fichier de log (optionnel)
        
    Returns:
        logging.Logger: Instance du logger
        
    Raises:
        RuntimeError: Si le système de logging n'est pas initialisé
    """
    if _security_logger is None:
        raise RuntimeError("Le système de logging n'est pas initialisé. "
                         "Appelez init_logging() d'abord.")
    return _security_logger.get_logger(name, log_file)

def log_security_event(logger_name: str, event_type: str, 
                      details: Dict[str, Any], level: str = 'INFO') -> None:
    """
    Fonction helper pour enregistrer un événement de sécurité.
    
    Args:
        logger_name: Nom du logger
        event_type: Type d'événement
        details: Détails de l'événement
        level: Niveau de log
    """
    if _security_logger is None:
        raise RuntimeError("Le système de logging n'est pas initialisé.")
    _security_logger.log_security_event(logger_name, event_type, details, level)