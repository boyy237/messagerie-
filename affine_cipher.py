"""
╔══════════════════════════════════════════════════════════════╗
║           CHIFFREMENT AFFINE — Module Cryptographique        ║
║                                                              ║
║  Le chiffrement affine est un chiffrement par substitution   ║
║  monoalphabétique défini par la fonction :                   ║
║     E(x) = (a·x + b) mod m                                  ║
║     D(y) = a⁻¹·(y - b) mod m                                ║
║                                                              ║
║  Conditions : gcd(a, m) = 1  (a doit être premier avec m)   ║
╚══════════════════════════════════════════════════════════════╝
"""

import math
import random
import string
import unicodedata


# ─────────────────────────────────────────────
#  CONSTANTES
# ─────────────────────────────────────────────

ALPHABET_FR = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
M = len(ALPHABET_FR)  # 26

# Valeurs de 'a' valides : celles dont pgcd(a, 26) = 1
VALID_A = [a for a in range(1, M) if math.gcd(a, M) == 1]
# [1,3,5,7,9,11,15,17,19,21,23,25]


# ─────────────────────────────────────────────
#  UTILITAIRES MATHÉMATIQUES
# ─────────────────────────────────────────────

def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """
    Algorithme d'Euclide étendu.
    Retourne (gcd, x, y) tels que : a*x + b*y = gcd(a, b)
    """
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    return gcd, y1, x1 - (a // b) * y1


def mod_inverse(a: int, m: int) -> int:
    """
    Calcule l'inverse modulaire de a modulo m.
    Lève une ValueError si l'inverse n'existe pas (pgcd(a,m) ≠ 1).
    """
    gcd, x, _ = extended_gcd(a % m, m)
    if gcd != 1:
        raise ValueError(
            f"L'inverse modulaire de {a} mod {m} n'existe pas. "
            f"pgcd({a}, {m}) = {gcd} ≠ 1. "
            f"Choisissez a parmi : {VALID_A}"
        )
    return x % m


def normalize_char(c: str) -> str:
    """
    Normalise un caractère Unicode en ASCII (retire les accents).
    É → E, à → A, ç → C, etc.
    """
    nfc = unicodedata.normalize('NFD', c)
    return ''.join(ch for ch in nfc if unicodedata.category(ch) != 'Mn')


# ─────────────────────────────────────────────
#  CLASSE PRINCIPALE : AffineCipher
# ─────────────────────────────────────────────

class AffineCipher:
    """
    Implémentation du chiffrement affine sur l'alphabet latin (26 lettres).

    Paramètres :
      a (int) : clé multiplicative — doit vérifier pgcd(a, 26) = 1
      b (int) : clé additive (décalage) — entier quelconque dans [0, 25]

    La clé secrète partagée est la paire (a, b).
    """

    def __init__(self, a: int, b: int):
        if math.gcd(a, M) != 1:
            raise ValueError(
                f"Clé invalide : a={a} doit être premier avec m={M}.\n"
                f"Valeurs autorisées : {VALID_A}"
            )
        self.a = a % M
        self.b = b % M
        self.a_inv = mod_inverse(self.a, M)

    # ── Chiffrement ───────────────────────────

    def encrypt_char(self, c: str) -> str:
        """Chiffre un caractère unique (lettre majuscule A–Z)."""
        x = ord(c) - ord('A')
        y = (self.a * x + self.b) % M
        return chr(y + ord('A'))

    def decrypt_char(self, c: str) -> str:
        """Déchiffre un caractère unique."""
        y = ord(c) - ord('A')
        x = (self.a_inv * (y - self.b)) % M
        return chr(x + ord('A'))

    def encrypt(self, plaintext: str) -> str:
        """
        Chiffre un message en clair.
        - Convertit en majuscules
        - Retire les accents
        - Ne chiffre que les lettres (conserve chiffres, espaces, ponctuation)
        """
        result = []
        for c in plaintext:
            c_norm = normalize_char(c).upper()
            if c_norm.isalpha() and c_norm in ALPHABET_FR:
                result.append(self.encrypt_char(c_norm))
            else:
                result.append(c)  # conserve tel quel
        return ''.join(result)

    def decrypt(self, ciphertext: str) -> str:
        """
        Déchiffre un message chiffré.
        Les caractères non-alphabétiques sont conservés tels quels.
        """
        result = []
        for c in ciphertext:
            c_upper = c.upper()
            if c_upper.isalpha() and c_upper in ALPHABET_FR:
                decrypted = self.decrypt_char(c_upper)
                # Conserver la casse originale
                result.append(decrypted if c.isupper() else decrypted.lower())
            else:
                result.append(c)
        return ''.join(result)

    # ── Informations ──────────────────────────

    def key_info(self) -> dict:
        """Retourne les informations complètes sur la clé."""
        return {
            "a": self.a,
            "b": self.b,
            "a_inverse_mod_26": self.a_inv,
            "m": M,
            "formule_chiffrement": f"E(x) = ({self.a}·x + {self.b}) mod {M}",
            "formule_dechiffrement": f"D(y) = {self.a_inv}·(y - {self.b}) mod {M}",
        }

    def show_substitution_table(self) -> None:
        """Affiche la table de substitution complète."""
        print("\n┌─────────────────────────────────────────────────────┐")
        print(f"│  Table de substitution  [a={self.a}, b={self.b}]          │")
        print("├───────────┬──────────────────────────────────────────┤")
        print("│  Clair    │", ' '.join(ALPHABET_FR), "│")
        encrypted = ''.join(self.encrypt_char(c) for c in ALPHABET_FR)
        print("│  Chiffré  │", ' '.join(encrypted), "│")
        print("└───────────┴──────────────────────────────────────────┘\n")

    def __repr__(self) -> str:
        return (f"AffineCipher(a={self.a}, b={self.b}, "
                f"a⁻¹={self.a_inv} mod {M})")


# ─────────────────────────────────────────────
#  GÉNÉRATEUR DE CLÉS
# ─────────────────────────────────────────────

class KeyManager:
    """
    Gestionnaire de clés pour le chiffrement affine.
    Génère et valide des paires de clés (a, b).
    """

    @staticmethod
    def generate_key() -> tuple[int, int]:
        """Génère une paire de clés aléatoire et valide."""
        a = random.choice(VALID_A)
        b = random.randint(0, M - 1)
        return a, b

    @staticmethod
    def is_valid_key(a: int, b: int) -> bool:
        """Vérifie si la paire (a, b) est une clé valide."""
        return math.gcd(a, M) == 1 and 0 <= b < M

    @staticmethod
    def list_valid_a() -> list[int]:
        """Retourne toutes les valeurs valides pour a."""
        return VALID_A.copy()

    @staticmethod
    def key_strength(a: int, b: int) -> str:
        """Évalue qualitativement la force de la clé (heuristique simple)."""
        if a == 1:
            return "FAIBLE (César simple, a=1)"
        if b == 0:
            return "FAIBLE (pas de décalage, b=0)"
        if a in [1, 3] and b < 5:
            return "MOYENNE"
        return "BONNE"


# ─────────────────────────────────────────────
#  PROTOCOLE D'ÉCHANGE (Alice ↔ Bob)
# ─────────────────────────────────────────────

class SecureChannel:
    """
    Simule un canal de communication chiffré entre deux utilisateurs.
    Les deux parties partagent la même clé (a, b) — chiffrement symétrique.
    """

    def __init__(self, user_a: str, user_b: str, a: int, b: int):
        self.user_a = user_a
        self.user_b = user_b
        self.cipher = AffineCipher(a, b)
        self.messages: list[dict] = []

    def send(self, sender: str, plaintext: str) -> dict:
        """Envoie un message chiffré."""
        if sender not in (self.user_a, self.user_b):
            raise ValueError(f"Utilisateur inconnu : {sender}")

        recipient = self.user_b if sender == self.user_a else self.user_a
        ciphertext = self.cipher.encrypt(plaintext)

        msg = {
            "de": sender,
            "à": recipient,
            "clair": plaintext,
            "chiffré": ciphertext,
        }
        self.messages.append(msg)
        return msg

    def receive(self, ciphertext: str) -> str:
        """Déchiffre un message reçu."""
        return self.cipher.decrypt(ciphertext)

    def show_history(self) -> None:
        """Affiche l'historique des échanges."""
        print("\n" + "═" * 60)
        print(f"  Historique du canal : {self.user_a} ↔ {self.user_b}")
        print("═" * 60)
        for i, msg in enumerate(self.messages, 1):
            print(f"\n  [{i}] {msg['de']} → {msg['à']}")
            print(f"       Clair   : {msg['clair']}")
            print(f"       Chiffré : {msg['chiffré']}")
        print("\n" + "═" * 60)


# ─────────────────────────────────────────────
#  DÉMONSTRATION
# ─────────────────────────────────────────────

def demo():
    print("╔══════════════════════════════════════════════════════╗")
    print("║        DÉMONSTRATION — Chiffrement Affine            ║")
    print("╚══════════════════════════════════════════════════════╝\n")

    # ── 1. Génération de clé ──────────────────
    km = KeyManager()
    a, b = km.generate_key()
    print(f"🔑 Clé générée : a={a}, b={b}")
    print(f"   Force      : {km.key_strength(a, b)}\n")

    # ── 2. Initialisation du chiffre ──────────
    cipher = AffineCipher(a, b)
    print(cipher)
    info = cipher.key_info()
    print(f"   {info['formule_chiffrement']}")
    print(f"   {info['formule_dechiffrement']}")
    cipher.show_substitution_table()

    # ── 3. Canal sécurisé ─────────────────────
    channel = SecureChannel("Alice", "Bob", a, b)

    messages = [
        ("Alice", "Rendez-vous ce soir à 21h au café de la Paix."),
        ("Bob",   "Compris. J'apporterai le document confidentiel."),
        ("Alice", "Parfait ! Ne parle à personne de notre plan."),
    ]

    for sender, text in messages:
        msg = channel.send(sender, text)
        # Vérification intégrité
        recovered = channel.receive(msg["chiffré"])
        # On compare après normalisation des accents (chiffrement perd les accents)
        def _norm(s):
            s2 = ''.join(normalize_char(c) for c in s)
            return s2.upper()
        assert _norm(recovered) == _norm(msg["clair"]), "❌ Erreur de déchiffrement !"

    channel.show_history()

    # ── 4. Vérification mathématique ─────────
    print("\n✅ Vérification cryptographique :")
    test = "CRYPTOGRAPHIE"
    enc = cipher.encrypt(test)
    dec = cipher.decrypt(enc)
    print(f"   Original  : {test}")
    print(f"   Chiffré   : {enc}")
    print(f"   Déchiffré : {dec}")
    assert dec == test, "❌ Le déchiffrement ne redonne pas l'original !"
    print("   ✓ Intégrité parfaite vérifiée\n")

    # ── 5. Résistance aux caractères spéciaux ─
    special = "Héllo, Wörld! 123 — €"
    enc_s = cipher.encrypt(special)
    dec_s = cipher.decrypt(enc_s)
    print(f"   Spécial chiffré : {enc_s}")
    print(f"   Spécial déchiffré : {dec_s}")
    print("\n🔐 Démonstration terminée avec succès.\n")


if __name__ == "__main__":
    demo()
