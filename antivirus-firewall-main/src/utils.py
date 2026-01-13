"""
Module utilitaires pour le projet Antivirus + Firewall
Contient les fonctions communes et helpers utilisés dans tout le projet

Ce module évite la duplication de code et centralise les opérations
fréquemment utilisées comme :
- Calcul de hash MD5 sécurisé
- Validation des adresses IP
- Gestion des fichiers et permissions
- Fonctions de sécurité
"""

import hashlib
import json
import os
import re
import shutil
import socket
import stat
import sys
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple, Union
import logging


def calculate_md5_hash(file_path: str, chunk_size: int = 4096) -> Optional[str]:
    """
    Calcule le hash MD5 d'un fichier en lecture par chunks.
    
    Cette approche par chunks est cruciale pour :
    - Éviter de charger de gros fichiers en mémoire
    - Permettre le scan de fichiers de plusieurs GB
    - Maintenir des performances acceptables
    
    Args:
        file_path: Chemin vers le fichier à hasher
        chunk_size: Taille des chunks en bytes (défaut: 4096)
        
    Returns:
        str: Hash MD5 en hexadécimal, None si erreur
        
    Note:
        MD5 n'est pas cryptographiquement sûr mais suffisant pour 
        la détection de signatures connues dans un contexte académique.
    """
    try:
        # Initialiser l'objet MD5
        md5_hash = hashlib.md5()
        
        # Ouvrir le fichier en mode binaire pour lecture correcte
        with open(file_path, 'rb') as file:
            # Lire le fichier par chunks pour éviter les problèmes mémoire
            while chunk := file.read(chunk_size):
                md5_hash.update(chunk)
        
        # Retourner le hash en format hexadécimal (standard)
        return md5_hash.hexdigest().lower()
        
    except (IOError, OSError, PermissionError) as e:
        # Log l'erreur mais ne pas interrompre le programme
        logging.getLogger('utils').warning(
            f"Impossible de calculer le MD5 de {file_path}: {e}"
        )
        return None


def is_valid_ip(ip_address: str) -> bool:
    """
    Valide qu'une chaîne représente une adresse IP valide.
    
    Args:
        ip_address: L'adresse IP à valider
        
    Returns:
        bool: True si l'IP est valide, False sinon
        
    Note:
        Supporte IPv4 uniquement pour simplifier le projet académique.
        Extension IPv6 possible en TODO.
    """
    try:
        # Utiliser socket.inet_aton pour validation stricte IPv4
        socket.inet_aton(ip_address)
        return True
    except socket.error:
        return False


def is_private_ip(ip_address: str) -> bool:
    """
    Détermine si une adresse IP appartient aux plages privées.
    
    Plages privées RFC 1918:
    - 10.0.0.0/8 (10.0.0.0 à 10.255.255.255)
    - 172.16.0.0/12 (172.16.0.0 à 172.31.255.255)  
    - 192.168.0.0/16 (192.168.0.0 à 192.168.255.255)
    
    Args:
        ip_address: L'adresse IP à tester
        
    Returns:
        bool: True si l'IP est privée
    """
    if not is_valid_ip(ip_address):
        return False
    
    # Convertir l'IP en entier pour comparaison
    ip_parts = [int(part) for part in ip_address.split('.')]
    ip_int = (ip_parts[0] << 24) + (ip_parts[1] << 16) + (ip_parts[2] << 8) + ip_parts[3]
    
    # Vérifier les plages privées
    private_ranges = [
        (0x0A000000, 0x0AFFFFFF),  # 10.0.0.0/8
        (0xAC100000, 0xAC1FFFFF),  # 172.16.0.0/12
        (0xC0A80000, 0xC0A8FFFF),  # 192.168.0.0/16
    ]
    
    return any(start <= ip_int <= end for start, end in private_ranges)


def load_json_file(file_path: str, default_value: Any = None) -> Any:
    """
    Charge un fichier JSON avec gestion d'erreur gracieuse.
    
    Args:
        file_path: Chemin vers le fichier JSON
        default_value: Valeur par défaut si le fichier n'existe pas ou est invalide
        
    Returns:
        Any: Données JSON chargées ou valeur par défaut
    """
    try:
        with open(file_path, 'r', encoding='utf-8') as file:
            return json.load(file)
    except (FileNotFoundError, json.JSONDecodeError, IOError) as e:
        logging.getLogger('utils').warning(
            f"Impossible de charger {file_path}: {e}. Utilisation de la valeur par défaut."
        )
        return default_value


def save_json_file(data: Any, file_path: str) -> bool:
    """
    Sauvegarde des données dans un fichier JSON.
    
    Args:
        data: Données à sauvegarder
        file_path: Chemin de destination
        
    Returns:
        bool: True si succès, False sinon
    """
    try:
        # Créer le répertoire parent si nécessaire
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        
        with open(file_path, 'w', encoding='utf-8') as file:
            json.dump(data, file, indent=2, ensure_ascii=False)
        return True
    except (IOError, OSError) as e:
        logging.getLogger('utils').error(f"Impossible de sauvegarder {file_path}: {e}")
        return False


def safe_move_file(source: str, destination_dir: str) -> Optional[str]:
    """
    Déplace un fichier de manière sécurisée vers un répertoire de destination.
    
    Cette fonction est utilisée pour la quarantaine des fichiers infectés.
    Elle gère les collisions de noms et crée les répertoires nécessaires.
    
    Args:
        source: Chemin du fichier source
        destination_dir: Répertoire de destination
        
    Returns:
        str: Chemin du fichier déplacé, None si erreur
    """
    try:
        # Créer le répertoire de destination s'il n'existe pas
        os.makedirs(destination_dir, exist_ok=True)
        
        # Construire le chemin de destination
        filename = os.path.basename(source)
        destination_path = os.path.join(destination_dir, filename)
        
        # Gérer les collisions de noms en ajoutant un suffixe
        counter = 1
        while os.path.exists(destination_path):
            name, ext = os.path.splitext(filename)
            new_filename = f"{name}_{counter}{ext}"
            destination_path = os.path.join(destination_dir, new_filename)
            counter += 1
        
        # Déplacer le fichier
        shutil.move(source, destination_path)
        
        logging.getLogger('utils').info(f"Fichier déplacé: {source} -> {destination_path}")
        return destination_path
        
    except (IOError, OSError, shutil.Error) as e:
        logging.getLogger('utils').error(f"Impossible de déplacer {source}: {e}")
        return None


def get_file_info(file_path: str) -> Dict[str, Any]:
    """
    Récupère des informations détaillées sur un fichier.
    
    Args:
        file_path: Chemin vers le fichier
        
    Returns:
        dict: Informations sur le fichier (taille, permissions, dates, etc.)
    """
    try:
        stat_info = os.stat(file_path)
        path_obj = Path(file_path)
        
        return {
            'path': file_path,
            'size': stat_info.st_size,
            'extension': path_obj.suffix.lower(),
            'is_executable': bool(stat_info.st_mode & stat.S_IEXEC),
            'is_hidden': path_obj.name.startswith('.') or bool(stat_info.st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN if sys.platform == 'win32' else False),
            'modified_time': stat_info.st_mtime,
            'created_time': stat_info.st_ctime,
            'permissions': oct(stat_info.st_mode)[-3:],  # 3 derniers chiffres octaux
        }
    except (OSError, IOError):
        return {'path': file_path, 'error': 'Impossible d\'accéder au fichier'}


def is_suspicious_file(file_info: Dict[str, Any], config: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """
    Analyse heuristique simple pour détecter des fichiers suspects.
    
    Cette fonction implémente des règles de base pour identifier
    des fichiers potentiellement malveillants sans signature connue.
    
    Args:
        file_info: Informations sur le fichier (de get_file_info)
        config: Configuration avec seuils et règles
        
    Returns:
        tuple: (is_suspicious, list_of_reasons)
        
    Note:
        Heuristiques basiques pour projet académique. Dans un vrai antivirus,
        on aurait des analyses comportementales bien plus sophistiquées.
    """
    suspicious = False
    reasons = []
    
    # Règle 1: Fichiers exécutables cachés (suspect)
    if file_info.get('is_hidden', False) and file_info.get('is_executable', False):
        suspicious = True
        reasons.append("Fichier exécutable caché")
    
    # Règle 2: Extensions suspectes
    suspicious_extensions = config.get('antivirus', {}).get('suspicious_extensions', 
                                                          ['.scr', '.pif', '.com', '.bat', '.cmd'])
    if file_info.get('extension') in suspicious_extensions:
        suspicious = True
        reasons.append(f"Extension suspecte: {file_info.get('extension')}")
    
    # Règle 3: Fichiers très petits ou très gros (inhabituel)
    size = file_info.get('size', 0)
    if size > 0:  # Ignorer les fichiers de taille 0
        if size < 100:  # Moins de 100 bytes
            suspicious = True
            reasons.append("Fichier extrêmement petit")
        elif size > 100 * 1024 * 1024:  # Plus de 100MB
            suspicious = True
            reasons.append("Fichier extrêmement volumineux")
    
    # Règle 4: Double extension (ex: document.pdf.exe)
    filename = os.path.basename(file_info.get('path', ''))
    if filename.count('.') > 1:
        parts = filename.split('.')
        if len(parts) >= 3 and parts[-1].lower() in ['exe', 'scr', 'com']:
            suspicious = True
            reasons.append("Double extension suspecte")
    
    return suspicious, reasons


def format_file_size(size_bytes: int) -> str:
    """
    Formate une taille de fichier en unités lisibles.
    
    Args:
        size_bytes: Taille en bytes
        
    Returns:
        str: Taille formatée (ex: "1.5 MB")
    """
    if size_bytes == 0:
        return "0 B"
    
    units = ['B', 'KB', 'MB', 'GB', 'TB']
    unit_index = 0
    size = float(size_bytes)
    
    while size >= 1024 and unit_index < len(units) - 1:
        size /= 1024
        unit_index += 1
    
    return f"{size:.1f} {units[unit_index]}"


def sanitize_filename(filename: str) -> str:
    """
    Nettoie un nom de fichier pour éviter les caractères dangereux.
    
    Args:
        filename: Nom de fichier à nettoyer
        
    Returns:
        str: Nom de fichier sécurisé
    """
    # Remplacer les caractères interdits par des underscores
    forbidden_chars = r'[<>:"/\\|?*]'
    sanitized = re.sub(forbidden_chars, '_', filename)
    
    # Limiter la longueur pour éviter les problèmes de système de fichiers
    if len(sanitized) > 200:
        name, ext = os.path.splitext(sanitized)
        sanitized = name[:200-len(ext)] + ext
    
    return sanitized


def check_admin_privileges() -> bool:
    """
    Vérifie si le programme s'exécute avec des privilèges administrateur.
    
    Returns:
        bool: True si admin/root, False sinon
        
    Note:
        Nécessaire pour certaines fonctions du firewall (raw sockets).
    """
    try:
        if sys.platform == 'win32':
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.getuid() == 0
    except Exception:
        return False


def get_network_interfaces() -> List[Dict[str, str]]:
    """
    Récupère la liste des interfaces réseau disponibles.
    
    Returns:
        list: Liste des interfaces avec leurs informations
        
    Note:
        Utile pour configurer le monitoring firewall.
    """
    interfaces = []
    
    try:
        # Méthode simple utilisant socket (limité mais portable)
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
        
        interfaces.append({
            'name': 'local',
            'ip': local_ip,
            'hostname': hostname
        })
        
        # Ajouter l'interface de bouclage
        interfaces.append({
            'name': 'loopback',
            'ip': '127.0.0.1',
            'hostname': 'localhost'
        })
        
    except Exception as e:
        logging.getLogger('utils').warning(f"Impossible de récupérer les interfaces: {e}")
    
    return interfaces


# Constantes utiles pour le projet
EICAR_TEST_STRING = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EICAR_MD5_HASH = "44d88612fea8a8f36de82e1278abb02f"  # MD5 du string EICAR

# Extensions de fichiers communes par catégorie
EXECUTABLE_EXTENSIONS = {'.exe', '.msi', '.bat', '.cmd', '.scr', '.pif', '.com'}
DOCUMENT_EXTENSIONS = {'.doc', '.docx', '.pdf', '.xls', '.xlsx', '.ppt', '.pptx'}
ARCHIVE_EXTENSIONS = {'.zip', '.rar', '.7z', '.tar', '.gz', '.bz2'}
SCRIPT_EXTENSIONS = {'.py', '.js', '.vbs', '.ps1', '.sh'}

def get_file_category(file_path: str) -> str:
    """
    Détermine la catégorie d'un fichier basée sur son extension.
    
    Args:
        file_path: Chemin vers le fichier
        
    Returns:
        str: Catégorie du fichier ('executable', 'document', 'archive', 'script', 'other')
    """
    ext = Path(file_path).suffix.lower()
    
    if ext in EXECUTABLE_EXTENSIONS:
        return 'executable'
    elif ext in DOCUMENT_EXTENSIONS:
        return 'document'
    elif ext in ARCHIVE_EXTENSIONS:
        return 'archive'
    elif ext in SCRIPT_EXTENSIONS:
        return 'script'
    else:
        return 'other'