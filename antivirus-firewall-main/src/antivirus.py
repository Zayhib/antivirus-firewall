"""
Module Antivirus Scanner pour la détection de malwares par signatures MD5
Implémente un scanner basique mais fonctionnel pour projet académique

Ce module constitue le cœur du système antivirus. Il utilise une approche
classique de détection par signatures MD5 pour identifier les malwares connus.

Fonctionnalités implémentées:
- Scan récursif de répertoires avec os.walk()
- Calcul MD5 optimisé par chunks (4096 bytes par défaut)
- Comparaison avec base de signatures chargée depuis fichier
- Quarantaine automatique des fichiers infectés
- Logging détaillé de toutes les opérations
- Support du fichier test EICAR
- Analyse heuristique basique (optionnelle)

Limitations assumées (contexte académique):
- MD5 vulnérable aux collisions (mais suffisant pour démonstration)
- Détection uniquement par signature (pas d'analyse comportementale)
- Pas de détection de polymorphisme avancé
"""

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Set, Optional, Tuple, Any, Callable
import logging

# Imports locaux du projet
from .utils import (
    calculate_md5_hash, 
    safe_move_file, 
    get_file_info, 
    is_suspicious_file,
    format_file_size,
    get_file_category,
    EICAR_MD5_HASH
)
from .logger import log_security_event

# Import conditionnel de tqdm pour barre de progression
try:
    from tqdm import tqdm
    TQDM_AVAILABLE = True
except ImportError:
    TQDM_AVAILABLE = False


@dataclass
class ScanResult:
    """
    Classe de données pour encapsuler les résultats d'un scan.
    
    Cette structure standardisée facilite le traitement des résultats
    et l'extension future avec d'autres métadonnées.
    """
    file_path: str
    file_hash: str
    is_infected: bool
    signature_matched: Optional[str] = None
    file_size: int = 0
    scan_duration: float = 0.0
    heuristic_suspicious: bool = False
    heuristic_reasons: List[str] = None
    error_message: Optional[str] = None

    def __post_init__(self):
        """Initialise les listes vides pour éviter les mutations."""
        if self.heuristic_reasons is None:
            self.heuristic_reasons = []


class SignatureDatabase:
    """
    Gestionnaire de la base de signatures malveillantes.
    
    Cette classe encapsule le chargement, la mise à jour et la recherche
    dans la base de signatures MD5. Elle permet un rechargement dynamique
    et une gestion efficace de grandes bases de signatures.
    """
    
    def __init__(self, signatures_file: str):
        """
        Initialise la base de signatures.
        
        Args:
            signatures_file: Chemin vers le fichier de signatures
        """
        self.signatures_file = signatures_file
        self.signatures: Dict[str, str] = {}  # MD5 -> nom_malware
        self._last_modified = 0
        self._lock = threading.RLock()  # Verrou pour thread-safety
        self.load_signatures()
    
    def load_signatures(self) -> int:
        """
        Charge les signatures depuis le fichier.
        
        Format attendu du fichier signatures.txt:
        hash_md5:nom_du_malware
        
        Returns:
            int: Nombre de signatures chargées
        """
        with self._lock:
            try:
                if not os.path.exists(self.signatures_file):
                    logging.getLogger('antivirus').warning(
                        f"Fichier de signatures non trouvé: {self.signatures_file}"
                    )
                    return 0
                
                # Vérifier si le fichier a été modifié
                current_mtime = os.path.getmtime(self.signatures_file)
                if current_mtime <= self._last_modified:
                    return len(self.signatures)  # Pas de rechargement nécessaire
                
                # Charger les signatures
                signatures_loaded = 0
                with open(self.signatures_file, 'r', encoding='utf-8') as file:
                    for line_num, line in enumerate(file, 1):
                        line = line.strip()
                        
                        # Ignorer les lignes vides et commentaires
                        if not line or line.startswith('#'):
                            continue
                        
                        # Parser le format hash:nom_malware
                        if ':' in line:
                            hash_md5, malware_name = line.split(':', 1)
                            hash_md5 = hash_md5.strip().lower()
                            malware_name = malware_name.strip()
                            
                            # Validation basique du hash MD5
                            if len(hash_md5) == 32 and all(c in '0123456789abcdef' for c in hash_md5):
                                self.signatures[hash_md5] = malware_name
                                signatures_loaded += 1
                            else:
                                logging.getLogger('antivirus').warning(
                                    f"Hash MD5 invalide ligne {line_num}: {hash_md5}"
                                )
                        else:
                            logging.getLogger('antivirus').warning(
                                f"Format invalide ligne {line_num}: {line}"
                            )
                
                self._last_modified = current_mtime
                logging.getLogger('antivirus').info(
                    f"Base de signatures mise à jour: {signatures_loaded} signatures chargées"
                )
                return signatures_loaded
                
            except (IOError, OSError) as e:
                logging.getLogger('antivirus').error(
                    f"Erreur lors du chargement des signatures: {e}"
                )
                return 0
    
    def check_signature(self, file_hash: str) -> Optional[str]:
        """
        Vérifie si un hash correspond à une signature connue.
        
        Args:
            file_hash: Hash MD5 à vérifier
            
        Returns:
            str: Nom du malware si trouvé, None sinon
        """
        with self._lock:
            return self.signatures.get(file_hash.lower())
    
    def get_signature_count(self) -> int:
        """Retourne le nombre de signatures chargées."""
        with self._lock:
            return len(self.signatures)
    
    def add_signature(self, file_hash: str, malware_name: str, 
                     save_to_file: bool = True) -> bool:
        """
        Ajoute une nouvelle signature à la base.
        
        Args:
            file_hash: Hash MD5 du malware
            malware_name: Nom du malware
            save_to_file: Sauvegarder dans le fichier (défaut: True)
            
        Returns:
            bool: True si ajout réussi
        """
        with self._lock:
            hash_clean = file_hash.lower().strip()
            
            # Validation du hash
            if len(hash_clean) != 32 or not all(c in '0123456789abcdef' for c in hash_clean):
                return False
            
            self.signatures[hash_clean] = malware_name
            
            if save_to_file:
                try:
                    with open(self.signatures_file, 'a', encoding='utf-8') as file:
                        file.write(f"{hash_clean}:{malware_name}\n")
                    logging.getLogger('antivirus').info(
                        f"Nouvelle signature ajoutée: {malware_name} ({hash_clean})"
                    )
                except (IOError, OSError) as e:
                    logging.getLogger('antivirus').error(
                        f"Impossible de sauvegarder la signature: {e}"
                    )
                    return False
            
            return True


class AntivirusScanner:
    """
    Scanner antivirus principal utilisant la détection par signatures MD5.
    
    Cette classe implémente le moteur de scan avec:
    - Scan multithread pour performances
    - Quarantaine automatique
    - Logging détaillé
    - Analyse heuristique optionnelle
    - Support du test EICAR
    """
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialise le scanner antivirus.
        
        Args:
            config: Configuration complète du projet
        """
        self.config = config
        self.antivirus_config = config.get('antivirus', {})
        
        # Initialiser la base de signatures
        signatures_file = self.antivirus_config.get('signatures_file', 'data/signatures.txt')
        self.signature_db = SignatureDatabase(signatures_file)
        
        # Configuration des répertoires
        self.quarantine_dir = self.antivirus_config.get('quarantine_dir', 'quarantine')
        
        # Configuration du scan
        self.chunk_size = self.antivirus_config.get('scan_chunk_size', 4096)
        self.max_workers = self.antivirus_config.get('max_workers', 4)
        self.enable_heuristics = config.get('general', {}).get('enable_heuristics', False)
        
        # Statistiques
        self.stats = {
            'files_scanned': 0,
            'files_infected': 0,
            'files_quarantined': 0,
            'scan_errors': 0,
            'heuristic_detections': 0,
            'scan_start_time': 0,
            'scan_duration': 0
        }
        
        # Logger
        self.logger = logging.getLogger('antivirus')
        
        # Callback pour progression (optionnel)
        self.progress_callback: Optional[Callable[[int, int], None]] = None
    
    def set_progress_callback(self, callback: Callable[[int, int], None]) -> None:
        """
        Définit une fonction de callback pour le suivi de progression.
        
        Args:
            callback: Fonction appelée avec (fichiers_traités, total_fichiers)
        """
        self.progress_callback = callback
    
    def scan_file(self, file_path: str) -> ScanResult:
        """
        Scanne un fichier individuel pour détecter les malwares.
        
        Args:
            file_path: Chemin vers le fichier à scanner
            
        Returns:
            ScanResult: Résultats du scan
        """
        start_time = time.time()
        
        try:
            # Obtenir les informations du fichier
            file_info = get_file_info(file_path)
            
            if 'error' in file_info:
                return ScanResult(
                    file_path=file_path,
                    file_hash="",
                    is_infected=False,
                    error_message=file_info['error'],
                    scan_duration=time.time() - start_time
                )
            
            # Vérifier les limites de taille
            max_size = self.antivirus_config.get('max_file_size', 100 * 1024 * 1024)  # 100MB
            if file_info['size'] > max_size:
                self.logger.warning(
                    f"Fichier trop volumineux ignoré: {file_path} "
                    f"({format_file_size(file_info['size'])})"
                )
                return ScanResult(
                    file_path=file_path,
                    file_hash="",
                    is_infected=False,
                    error_message=f"Fichier trop volumineux ({format_file_size(file_info['size'])})",
                    scan_duration=time.time() - start_time
                )
            
            # Calculer le hash MD5
            file_hash = calculate_md5_hash(file_path, self.chunk_size)
            if file_hash is None:
                return ScanResult(
                    file_path=file_path,
                    file_hash="",
                    is_infected=False,
                    error_message="Impossible de calculer le hash MD5",
                    scan_duration=time.time() - start_time
                )
            
            # Vérifier contre les signatures
            signature_matched = self.signature_db.check_signature(file_hash)
            is_infected = signature_matched is not None
            
            # Analyse heuristique si activée
            heuristic_suspicious = False
            heuristic_reasons = []
            if self.enable_heuristics and not is_infected:
                heuristic_suspicious, heuristic_reasons = is_suspicious_file(file_info, self.config)
                if heuristic_suspicious:
                    self.stats['heuristic_detections'] += 1
            
            # Créer le résultat
            result = ScanResult(
                file_path=file_path,
                file_hash=file_hash,
                is_infected=is_infected,
                signature_matched=signature_matched,
                file_size=file_info['size'],
                scan_duration=time.time() - start_time,
                heuristic_suspicious=heuristic_suspicious,
                heuristic_reasons=heuristic_reasons
            )
            
            # Logger le résultat
            if is_infected:
                self.logger.warning(
                    f"MALWARE DÉTECTÉ: {file_path} - {signature_matched} (MD5: {file_hash})"
                )
                log_security_event(
                    'antivirus', 'MALWARE_DETECTED',
                    {
                        'file_path': file_path,
                        'file_hash': file_hash,
                        'malware_name': signature_matched,
                        'file_size': file_info['size'],
                        'detection_method': 'signature'
                    },
                    'WARNING'
                )
            elif heuristic_suspicious:
                self.logger.info(
                    f"Fichier suspect (heuristique): {file_path} - {', '.join(heuristic_reasons)}"
                )
                log_security_event(
                    'antivirus', 'SUSPICIOUS_FILE',
                    {
                        'file_path': file_path,
                        'file_hash': file_hash,
                        'reasons': heuristic_reasons,
                        'detection_method': 'heuristic'
                    },
                    'INFO'
                )
            else:
                self.logger.debug(f"Fichier propre: {file_path} (MD5: {file_hash})")
            
            return result
            
        except Exception as e:
            self.logger.error(f"Erreur lors du scan de {file_path}: {e}")
            return ScanResult(
                file_path=file_path,
                file_hash="",
                is_infected=False,
                error_message=str(e),
                scan_duration=time.time() - start_time
            )
    
    def quarantine_file(self, file_path: str) -> bool:
        """
        Met un fichier en quarantaine.
        
        Args:
            file_path: Chemin du fichier à mettre en quarantaine
            
        Returns:
            bool: True si mis en quarantaine avec succès
        """
        try:
            # Créer le répertoire de quarantaine s'il n'existe pas
            os.makedirs(self.quarantine_dir, exist_ok=True)
            
            # Déplacer le fichier
            quarantine_path = safe_move_file(file_path, self.quarantine_dir)
            
            if quarantine_path:
                self.logger.info(f"Fichier mis en quarantaine: {file_path} -> {quarantine_path}")
                log_security_event(
                    'antivirus', 'FILE_QUARANTINED',
                    {
                        'original_path': file_path,
                        'quarantine_path': quarantine_path,
                        'action': 'quarantine'
                    },
                    'INFO'
                )
                self.stats['files_quarantined'] += 1
                return True
            else:
                self.logger.error(f"Échec de la mise en quarantaine: {file_path}")
                return False
                
        except Exception as e:
            self.logger.error(f"Erreur lors de la quarantaine de {file_path}: {e}")
            return False
    
    def get_files_to_scan(self, path: str) -> List[str]:
        """
        Récupère la liste des fichiers à scanner récursivement.
        
        Args:
            path: Répertoire ou fichier à scanner
            
        Returns:
            list: Liste des chemins de fichiers à scanner
        """
        files_to_scan = []
        
        if os.path.isfile(path):
            files_to_scan.append(path)
        elif os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                # Exclure le répertoire de quarantaine pour éviter les boucles
                if os.path.abspath(root) == os.path.abspath(self.quarantine_dir):
                    dirs.clear()  # Ne pas descendre dans ce répertoire
                    continue
                
                for file in files:
                    file_path = os.path.join(root, file)
                    
                    # Filtrer les extensions exclues
                    excluded_exts = self.antivirus_config.get('excluded_extensions', [])
                    if any(file_path.lower().endswith(ext) for ext in excluded_exts):
                        continue
                    
                    # Filtrer les fichiers cachés si configuré
                    if not self.antivirus_config.get('scan_hidden_files', True):
                        if file.startswith('.') or file.startswith('~'):
                            continue
                    
                    files_to_scan.append(file_path)
        
        return files_to_scan
    
    def scan_directory(self, directory_path: str, 
                      auto_quarantine: bool = True) -> Dict[str, Any]:
        """
        Scanne un répertoire complet de manière récursive.
        
        Args:
            directory_path: Répertoire à scanner
            auto_quarantine: Mettre automatiquement en quarantaine les fichiers infectés
            
        Returns:
            dict: Résultats détaillés du scan
        """
        self.logger.info(f"Début du scan du répertoire: {directory_path}")
        
        # Réinitialiser les statistiques
        self.stats = {key: 0 for key in self.stats}
        self.stats['scan_start_time'] = time.time()
        
        # Recharger les signatures
        signatures_count = self.signature_db.load_signatures()
        self.logger.info(f"Base de signatures: {signatures_count} signatures chargées")
        
        # Obtenir la liste des fichiers
        files_to_scan = self.get_files_to_scan(directory_path)
        total_files = len(files_to_scan)
        
        if total_files == 0:
            self.logger.warning(f"Aucun fichier trouvé dans: {directory_path}")
            return self._generate_scan_report([])
        
        self.logger.info(f"Scan de {total_files} fichiers avec {self.max_workers} workers")
        
        scan_results = []
        
        # Progress bar si tqdm disponible
        progress_bar = None
        if TQDM_AVAILABLE:
            progress_bar = tqdm(total=total_files, desc="Scanning files", unit="files")
        
        try:
            # Scan multithread pour améliorer les performances
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                # Soumettre tous les fichiers
                future_to_file = {
                    executor.submit(self.scan_file, file_path): file_path 
                    for file_path in files_to_scan
                }
                
                # Traiter les résultats au fur et à mesure
                for future in as_completed(future_to_file):
                    file_path = future_to_file[future]
                    
                    try:
                        result = future.result()
                        scan_results.append(result)
                        
                        # Mise à jour des statistiques
                        self.stats['files_scanned'] += 1
                        
                        if result.error_message:
                            self.stats['scan_errors'] += 1
                        elif result.is_infected:
                            self.stats['files_infected'] += 1
                            
                            # Quarantaine automatique si demandée
                            if auto_quarantine:
                                self.quarantine_file(result.file_path)
                        
                        # Callback de progression
                        if self.progress_callback:
                            self.progress_callback(self.stats['files_scanned'], total_files)
                        
                        # Mise à jour de la barre de progression
                        if progress_bar:
                            progress_bar.update(1)
                            
                    except Exception as e:
                        self.logger.error(f"Erreur lors du traitement de {file_path}: {e}")
                        self.stats['scan_errors'] += 1
                        
                        # Ajouter un résultat d'erreur
                        scan_results.append(ScanResult(
                            file_path=file_path,
                            file_hash="",
                            is_infected=False,
                            error_message=str(e)
                        ))
                        
                        if progress_bar:
                            progress_bar.update(1)
        
        finally:
            if progress_bar:
                progress_bar.close()
        
        # Finaliser les statistiques
        self.stats['scan_duration'] = time.time() - self.stats['scan_start_time']
        
        return self._generate_scan_report(scan_results)
    
    def _generate_scan_report(self, scan_results: List[ScanResult]) -> Dict[str, Any]:
        """
        Génère un rapport détaillé des résultats du scan.
        
        Args:
            scan_results: Liste des résultats de scan
            
        Returns:
            dict: Rapport structuré
        """
        # Séparer les résultats par catégorie
        infected_files = [r for r in scan_results if r.is_infected]
        suspicious_files = [r for r in scan_results if r.heuristic_suspicious]
        clean_files = [r for r in scan_results if not r.is_infected and not r.heuristic_suspicious and not r.error_message]
        error_files = [r for r in scan_results if r.error_message]
        
        # Calculer les métriques
        total_size_scanned = sum(r.file_size for r in scan_results if not r.error_message)
        avg_scan_time = sum(r.scan_duration for r in scan_results) / len(scan_results) if scan_results else 0
        
        report = {
            'summary': {
                'scan_duration': self.stats['scan_duration'],
                'files_scanned': self.stats['files_scanned'],
                'files_infected': self.stats['files_infected'],
                'files_suspicious': len(suspicious_files),
                'files_clean': len(clean_files),
                'files_errors': len(error_files),
                'files_quarantined': self.stats['files_quarantined'],
                'total_size_scanned': total_size_scanned,
                'average_scan_time': avg_scan_time,
                'signatures_loaded': self.signature_db.get_signature_count()
            },
            'infected_files': [
                {
                    'path': r.file_path,
                    'hash': r.file_hash,
                    'malware_name': r.signature_matched,
                    'size': r.file_size,
                    'category': get_file_category(r.file_path)
                }
                for r in infected_files
            ],
            'suspicious_files': [
                {
                    'path': r.file_path,
                    'hash': r.file_hash,
                    'reasons': r.heuristic_reasons,
                    'size': r.file_size
                }
                for r in suspicious_files
            ],
            'errors': [
                {
                    'path': r.file_path,
                    'error': r.error_message
                }
                for r in error_files
            ],
            'performance': {
                'files_per_second': self.stats['files_scanned'] / max(self.stats['scan_duration'], 0.001),
                'bytes_per_second': total_size_scanned / max(self.stats['scan_duration'], 0.001),
                'average_file_size': total_size_scanned / max(len(clean_files + infected_files), 1)
            }
        }
        
        # Logger le résumé
        self.logger.info(
            f"Scan terminé: {self.stats['files_scanned']} fichiers, "
            f"{self.stats['files_infected']} infectés, "
            f"{len(suspicious_files)} suspects, "
            f"{self.stats['scan_duration']:.2f}s"
        )
        
        return report
    
    def create_eicar_test_file(self, file_path: str = "test_files/eicar.txt") -> bool:
        """
        Crée un fichier de test EICAR pour valider la détection.
        
        Args:
            file_path: Chemin où créer le fichier EICAR
            
        Returns:
            bool: True si création réussie
        """
        try:
            # Créer le répertoire si nécessaire
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            
            # Écrire le contenu EICAR
            from .utils import EICAR_TEST_STRING
            with open(file_path, 'w', encoding='ascii') as file:
                file.write(EICAR_TEST_STRING)
            
            self.logger.info(f"Fichier test EICAR créé: {file_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"Impossible de créer le fichier EICAR: {e}")
            return False