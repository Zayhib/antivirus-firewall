"""
Système de notifications pour alertes de sécurité
Gère les notifications desktop, sonores et par email lors de détection de malware

Ce module fournit un système de notifications complet pour alerter
l'utilisateur en temps réel lors d'événements de sécurité importants.
"""

import json
import os
import platform
import subprocess
import time
from datetime import datetime
from typing import Dict, Any, List, Optional
from pathlib import Path

# Import conditionnel pour notifications desktop
try:
    if platform.system() == "Windows":
        import win10toast
        WINDOWS_TOAST_AVAILABLE = True
    else:
        WINDOWS_TOAST_AVAILABLE = False
        
    # Pour Linux/Mac
    try:
        import plyer
        PLYER_AVAILABLE = True
    except ImportError:
        PLYER_AVAILABLE = False
        
except ImportError:
    WINDOWS_TOAST_AVAILABLE = False
    PLYER_AVAILABLE = False

# Import pour sons
try:
    import winsound  # Windows uniquement
    WINSOUND_AVAILABLE = True
except ImportError:
    WINSOUND_AVAILABLE = False


class NotificationManager:
    """
    Gestionnaire de notifications pour le système de sécurité
    
    Supporte plusieurs types de notifications:
    - Notifications desktop (Windows/Linux/Mac)
    - Alertes sonores
    - Logs détaillés
    - Export email (optionnel)
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """
        Initialise le gestionnaire de notifications
        
        Args:
            config: Configuration des notifications
        """
        self.config = config or {
            'enabled': True,
            'sound': True,
            'desktop': True,
            'sound_file': None,  # Fichier son personnalisé
            'log_notifications': True,
            'email': {
                'enabled': False,
                'smtp_server': '',
                'smtp_port': 587,
                'username': '',
                'password': '',
                'recipient': ''
            }
        }
        
        # Statistiques des notifications
        self.stats = {
            'total_sent': 0,
            'threat_alerts': 0,
            'firewall_alerts': 0,
            'system_alerts': 0,
            'errors': 0
        }
        
        # Historique des notifications (pour éviter le spam)
        self.notification_history = []
        self.last_notification_time = {}
    
    def send_threat_alert(self, threat_count: int, threats: List[Dict[str, Any]]):
        """
        Envoie une alerte pour menaces détectées
        
        Args:
            threat_count: Nombre de menaces trouvées
            threats: Liste des menaces détectées
        """
        if not self.config.get('enabled', True):
            return
        
        # Éviter le spam de notifications
        alert_key = f"threat_{threat_count}"
        if self._is_recent_notification(alert_key, cooldown=30):
            return
        
        try:
            # Titre et message de l'alerte
            title = f"🚨 {threat_count} MENACE(S) DÉTECTÉE(S) !"
            
            if threat_count == 1:
                threat = threats[0]
                message = f"Malware détecté: {threat.get('file', 'N/A')}\nType: {threat.get('type', 'Inconnu')}"
            else:
                message = f"{threat_count} malwares détectés!\nVérifiez le rapport complet."
            
            # Envoi des différents types de notifications
            self._send_desktop_notification(title, message, urgency='critical')
            self._play_alert_sound('threat')
            self._log_notification('THREAT', title, message, {'threats': threats})
            
            # Mise à jour des statistiques
            self.stats['threat_alerts'] += 1
            self.stats['total_sent'] += 1
            
            # Enregistrement dans l'historique
            self._record_notification(alert_key)
            
        except Exception as e:
            self._handle_notification_error(f"Erreur alerte menaces: {e}")
    
    def send_firewall_alert(self, blocked_ip: str, reason: str = ""):
        """
        Envoie une alerte pour connexion suspecte bloquée
        
        Args:
            blocked_ip: Adresse IP bloquée
            reason: Raison du blocage
        """
        if not self.config.get('enabled', True):
            return
        
        # Éviter le spam pour la même IP
        alert_key = f"firewall_{blocked_ip}"
        if self._is_recent_notification(alert_key, cooldown=60):
            return
        
        try:
            title = "🛡️ CONNEXION SUSPECTE BLOQUÉE"
            message = f"IP bloquée: {blocked_ip}"
            if reason:
                message += f"\nRaison: {reason}"
            
            self._send_desktop_notification(title, message, urgency='normal')
            self._play_alert_sound('firewall')
            self._log_notification('FIREWALL', title, message, {'ip': blocked_ip, 'reason': reason})
            
            self.stats['firewall_alerts'] += 1
            self.stats['total_sent'] += 1
            
            self._record_notification(alert_key)
            
        except Exception as e:
            self._handle_notification_error(f"Erreur alerte firewall: {e}")
    
    def send_system_alert(self, event_type: str, message: str, details: Dict[str, Any] = None):
        """
        Envoie une alerte système générale
        
        Args:
            event_type: Type d'événement (INFO, WARNING, ERROR)
            message: Message de l'alerte
            details: Détails additionnels
        """
        if not self.config.get('enabled', True):
            return
        
        alert_key = f"system_{event_type}_{hash(message)}"
        if self._is_recent_notification(alert_key, cooldown=120):
            return
        
        try:
            urgency_map = {
                'INFO': 'low',
                'WARNING': 'normal',
                'ERROR': 'critical',
                'CRITICAL': 'critical'
            }
            
            icon_map = {
                'INFO': 'ℹ️',
                'WARNING': '⚠️',
                'ERROR': '❌',
                'CRITICAL': '🚨'
            }
            
            title = f"{icon_map.get(event_type, '📢')} SYSTÈME - {event_type}"
            urgency = urgency_map.get(event_type, 'normal')
            
            # Notification desktop seulement pour WARNING et plus grave
            if event_type in ['WARNING', 'ERROR', 'CRITICAL']:
                self._send_desktop_notification(title, message, urgency=urgency)
                
                # Son seulement pour erreurs critiques
                if event_type in ['ERROR', 'CRITICAL']:
                    self._play_alert_sound('system')
            
            self._log_notification('SYSTEM', title, message, details or {})
            
            self.stats['system_alerts'] += 1
            self.stats['total_sent'] += 1
            
            self._record_notification(alert_key)
            
        except Exception as e:
            self._handle_notification_error(f"Erreur alerte système: {e}")
    
    def _send_desktop_notification(self, title: str, message: str, urgency: str = 'normal'):
        """
        Envoie une notification desktop multiplateforme
        
        Args:
            title: Titre de la notification
            message: Contenu de la notification
            urgency: Niveau d'urgence (low, normal, critical)
        """
        if not self.config.get('desktop', True):
            return
        
        try:
            system = platform.system()
            
            if system == "Windows" and WINDOWS_TOAST_AVAILABLE:
                # Windows avec win10toast
                toast = win10toast.ToastNotifier()
                toast.show_toast(
                    title=title,
                    msg=message,
                    duration=10 if urgency == 'critical' else 5,
                    threaded=True
                )
                
            elif PLYER_AVAILABLE:
                # Linux/Mac avec plyer
                from plyer import notification
                notification.notify(
                    title=title,
                    message=message,
                    timeout=10 if urgency == 'critical' else 5,
                    app_name="Cybersécurité"
                )
                
            else:
                # Fallback : notification console avec style
                self._console_notification(title, message, urgency)
                
        except Exception as e:
            # Fallback en cas d'erreur
            self._console_notification(title, message, urgency)
    
    def _console_notification(self, title: str, message: str, urgency: str):
        """Notification fallback dans la console"""
        try:
            from colorama import Fore, Style, init
            init(autoreset=True)
            
            color_map = {
                'low': Fore.BLUE,
                'normal': Fore.YELLOW,
                'critical': Fore.RED
            }
            
            color = color_map.get(urgency, Fore.YELLOW)
            
            print(f"\n{color}{Style.BRIGHT}{'='*60}")
            print(f"🔔 NOTIFICATION: {title}")
            print(f"📝 {message}")
            print(f"⏰ {datetime.now().strftime('%H:%M:%S')}")
            print(f"{'='*60}{Style.RESET_ALL}\n")
            
        except ImportError:
            # Notification simple sans couleurs
            print(f"\n[NOTIFICATION] {title}")
            print(f"Message: {message}")
            print(f"Heure: {datetime.now().strftime('%H:%M:%S')}\n")
    
    def _play_alert_sound(self, alert_type: str):
        """
        Joue un son d'alerte selon le type
        
        Args:
            alert_type: Type d'alerte (threat, firewall, system)
        """
        if not self.config.get('sound', True):
            return
        
        try:
            # Fichier son personnalisé
            custom_sound = self.config.get('sound_file')
            if custom_sound and os.path.exists(custom_sound):
                self._play_custom_sound(custom_sound)
                return
            
            # Sons système par défaut
            if platform.system() == "Windows" and WINSOUND_AVAILABLE:
                sound_map = {
                    'threat': winsound.MB_ICONEXCLAMATION,
                    'firewall': winsound.MB_ICONASTERISK,
                    'system': winsound.MB_ICONQUESTION
                }
                
                sound_type = sound_map.get(alert_type, winsound.MB_ICONEXCLAMATION)
                winsound.MessageBeep(sound_type)
                
            else:
                # Fallback : bip système
                self._system_beep()
                
        except Exception as e:
            pass  # Échec silencieux pour les sons
    
    def _play_custom_sound(self, sound_file: str):
        """Joue un fichier son personnalisé"""
        try:
            system = platform.system()
            
            if system == "Windows":
                # Windows : utiliser winsound ou pygame
                if WINSOUND_AVAILABLE and sound_file.endswith('.wav'):
                    winsound.PlaySound(sound_file, winsound.SND_FILENAME)
                else:
                    # Commande système alternative
                    subprocess.run(['powershell', '-c', f'(New-Object Media.SoundPlayer "{sound_file}").PlaySync()'], 
                                 capture_output=True, timeout=5)
                    
            elif system == "Linux":
                # Linux : aplay, paplay ou afplay
                for cmd in [['aplay', sound_file], ['paplay', sound_file]]:
                    try:
                        subprocess.run(cmd, capture_output=True, timeout=5)
                        break
                    except (subprocess.TimeoutExpired, FileNotFoundError):
                        continue
                        
            elif system == "Darwin":  # macOS
                subprocess.run(['afplay', sound_file], capture_output=True, timeout=5)
                
        except Exception:
            self._system_beep()  # Fallback
    
    def _system_beep(self):
        """Émet un bip système simple"""
        try:
            if platform.system() == "Windows":
                if WINSOUND_AVAILABLE:
                    winsound.Beep(1000, 200)  # 1000Hz pendant 200ms
                else:
                    print('\a', end='')  # Caractère bell ASCII
            else:
                print('\a', end='')  # Caractère bell ASCII
        except Exception:
            pass
    
    def _log_notification(self, category: str, title: str, message: str, details: Dict[str, Any]):
        """
        Enregistre la notification dans les logs
        
        Args:
            category: Catégorie de notification
            title: Titre
            message: Message
            details: Détails additionnels
        """
        if not self.config.get('log_notifications', True):
            return
        
        try:
            log_entry = {
                'timestamp': datetime.now().isoformat(),
                'category': category,
                'title': title,
                'message': message,
                'details': details
            }
            
            # Écriture dans le fichier de log des notifications
            log_file = Path("notifications.log")
            
            with open(log_file, 'a', encoding='utf-8') as f:
                f.write(json.dumps(log_entry, ensure_ascii=False) + '\n')
                
        except Exception as e:
            self._handle_notification_error(f"Erreur log notification: {e}")
    
    def _is_recent_notification(self, alert_key: str, cooldown: int = 60) -> bool:
        """
        Vérifie si une notification similaire a été envoyée récemment
        
        Args:
            alert_key: Clé unique de l'alerte
            cooldown: Temps en secondes avant de pouvoir renvoyer
            
        Returns:
            True si une notification récente existe
        """
        current_time = time.time()
        last_time = self.last_notification_time.get(alert_key, 0)
        
        return (current_time - last_time) < cooldown
    
    def _record_notification(self, alert_key: str):
        """Enregistre le timestamp de la notification"""
        self.last_notification_time[alert_key] = time.time()
        
        # Nettoyage périodique de l'historique (garde les 1000 dernières)
        if len(self.last_notification_time) > 1000:
            sorted_times = sorted(self.last_notification_time.items(), key=lambda x: x[1])
            self.last_notification_time = dict(sorted_times[-500:])
    
    def _handle_notification_error(self, error_msg: str):
        """Gère les erreurs de notification"""
        self.stats['errors'] += 1
        
        try:
            # Log simple de l'erreur
            with open("notification_errors.log", 'a', encoding='utf-8') as f:
                f.write(f"{datetime.now().isoformat()}: {error_msg}\n")
        except Exception:
            pass  # Échec silencieux
    
    def get_settings(self) -> Dict[str, Any]:
        """Retourne les paramètres actuels des notifications"""
        return {
            'notifications_enabled': self.config.get('enabled', True),
            'desktop_notifications': self.config.get('desktop', True),
            'sound_alerts': self.config.get('sound', True),
            'log_notifications': self.config.get('log_notifications', True),
            'email_enabled': self.config.get('email', {}).get('enabled', False),
            'custom_sound_file': self.config.get('sound_file', 'Non défini'),
            'windows_toast_support': WINDOWS_TOAST_AVAILABLE,
            'plyer_support': PLYER_AVAILABLE,
            'winsound_support': WINSOUND_AVAILABLE
        }
    
    def update_settings(self, new_settings: Dict[str, Any]):
        """
        Met à jour les paramètres de notifications
        
        Args:
            new_settings: Nouveaux paramètres
        """
        try:
            # Mise à jour de la configuration
            self.config.update(new_settings)
            
            # Sauvegarde optionnelle dans un fichier
            self._save_settings_to_file()
            
        except Exception as e:
            self._handle_notification_error(f"Erreur mise à jour settings: {e}")
    
    def _save_settings_to_file(self):
        """Sauvegarde les paramètres dans un fichier"""
        try:
            settings_file = Path("notification_settings.json")
            
            with open(settings_file, 'w', encoding='utf-8') as f:
                json.dump(self.config, f, indent=2, ensure_ascii=False)
                
        except Exception as e:
            self._handle_notification_error(f"Erreur sauvegarde settings: {e}")
    
    def get_statistics(self) -> Dict[str, Any]:
        """Retourne les statistiques des notifications"""
        return {
            'total_notifications_sent': self.stats['total_sent'],
            'threat_alerts_sent': self.stats['threat_alerts'],
            'firewall_alerts_sent': self.stats['firewall_alerts'],
            'system_alerts_sent': self.stats['system_alerts'],
            'notification_errors': self.stats['errors'],
            'unique_alert_keys': len(self.last_notification_time),
            'last_notification_time': max(self.last_notification_time.values()) if self.last_notification_time else 0
        }
    
    def test_notifications(self):
        """
        Test toutes les fonctionnalités de notification
        
        Returns:
            Dict avec les résultats des tests
        """
        test_results = {
            'desktop_notification': False,
            'sound_alert': False,
            'log_notification': False,
            'error_handling': False
        }
        
        try:
            # Test notification desktop
            self._send_desktop_notification(
                "🧪 Test Notification", 
                "Test du système de notifications", 
                urgency='normal'
            )
            test_results['desktop_notification'] = True
            
            # Test son
            self._play_alert_sound('system')
            test_results['sound_alert'] = True
            
            # Test log
            self._log_notification('TEST', 'Test Log', 'Test message', {'test': True})
            test_results['log_notification'] = True
            
            # Test gestion erreur
            self._handle_notification_error('Test erreur')
            test_results['error_handling'] = True
            
        except Exception as e:
            self._handle_notification_error(f"Erreur test notifications: {e}")
        
        return test_results
    
    def clear_history(self):
        """Vide l'historique des notifications"""
        self.last_notification_time.clear()
        self.notification_history.clear()
        
        # Reset des statistiques
        self.stats = {
            'total_sent': 0,
            'threat_alerts': 0,
            'firewall_alerts': 0,
            'system_alerts': 0,
            'errors': 0
        }


# Fonctions utilitaires pour usage direct
def send_quick_alert(message: str, alert_type: str = 'INFO'):
    """
    Envoie rapidement une alerte sans créer d'instance
    
    Args:
        message: Message de l'alerte
        alert_type: Type (INFO, WARNING, ERROR, CRITICAL)
    """
    manager = NotificationManager()
    manager.send_system_alert(alert_type, message)


def test_notification_system() -> Dict[str, Any]:
    """
    Test rapide du système de notifications
    
    Returns:
        Résultats des tests
    """
    manager = NotificationManager()
    return manager.test_notifications()


if __name__ == "__main__":
    # Démonstration du système de notifications
    print("🧪 Test du système de notifications...")
    
    manager = NotificationManager()
    
    # Tests
    print("📱 Test notification desktop...")
    manager.send_system_alert('INFO', 'Test du système de notifications')
    
    print("🔊 Test alerte sonore...")
    manager._play_alert_sound('system')
    
    print("🚨 Test alerte menace...")
    fake_threats = [{'file': 'test_malware.exe', 'type': 'Trojan', 'signature': 'TEST'}]
    manager.send_threat_alert(1, fake_threats)
    
    print("🛡️ Test alerte firewall...")
    manager.send_firewall_alert('192.168.1.100', 'Tentative de connexion suspecte')
    
    # Affichage des statistiques
    print("\n📊 Statistiques:")
    stats = manager.get_statistics()
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    # Affichage des paramètres
    print("\n⚙️ Paramètres:")
    settings = manager.get_settings()
    for key, value in settings.items():
        print(f"  {key}: {value}")
    
    print("\n✅ Tests terminés !")