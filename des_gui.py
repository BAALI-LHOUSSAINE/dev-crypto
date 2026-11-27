# -*- coding: utf-8 -*-
"""
Implementation pedagogique de DES (ECB + padding PKCS7) avec interface Tkinter.
"""
import tkinter as tk
from tkinter import ttk, messagebox

# ------------------------------------------------------------------
# Tables de DES
# ------------------------------------------------------------------
IP = [58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4,
      62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
      57,49,41,33,25,17,9,1,  59,51,43,35,27,19,11,3,
      61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7]

FP = [40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31,
      38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
      36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27,
      34,2,42,10,50,18,58,26, 33,1,41,9,49,17,57,25]

E = [32,1,2,3,4,5, 4,5,6,7,8,9, 8,9,10,11,12,13, 12,13,14,15,16,17,
     16,17,18,19,20,21, 20,21,22,23,24,25, 24,25,26,27,28,29, 28,29,30,31,32,1]

P = [16,7,20,21,29,12,28,17, 1,15,23,26,5,18,31,10,
     2,8,24,14,32,27,3,9, 19,13,30,6,22,11,4,25]

PC1 = [57,49,41,33,25,17,9, 1,58,50,42,34,26,18, 10,2,59,51,43,35,27,
       19,11,3,60,52,44,36, 63,55,47,39,31,23,15, 7,62,54,46,38,30,22,
       14,6,61,53,45,37,29, 21,13,5,28,20,12,4]

PC2 = [14,17,11,24,1,5, 3,28,15,6,21,10, 23,19,12,4,26,8, 16,7,27,20,13,2,
       41,52,31,37,47,55, 30,40,51,45,33,48, 44,49,39,56,34,53, 46,42,50,36,29,32]

SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]

SBOX = [
 [[14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],[0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
  [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],[15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]],
 [[15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],[3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
  [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],[13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]],
 [[10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],[13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
  [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],[1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]],
 [[7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],[13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
  [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],[3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]],
 [[2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],[14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
  [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],[11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]],
 [[12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],[10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
  [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],[4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]],
 [[4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],[13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
  [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],[6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]],
 [[13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],[1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
  [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],[2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]],
]

# ------------------------------------------------------------------
# Fonctions utilitaires sur les bits
# ------------------------------------------------------------------
def bytes_to_bits(data):
    return [(byte >> (7 - i)) & 1 for byte in data for i in range(8)]

def bits_to_bytes(bits):
    return bytes(int("".join(map(str, bits[i:i+8])), 2) for i in range(0, len(bits), 8))

def permute(bits, table):
    return [bits[i - 1] for i in table]

def xor(a, b):
    return [x ^ y for x, y in zip(a, b)]

def rotl(bits, n):
    return bits[n:] + bits[:n]

# ------------------------------------------------------------------
# Coeur de DES
# ------------------------------------------------------------------
def generate_subkeys(key8):
    """Genere les 16 sous-cles de 48 bits a partir d'une cle de 8 octets."""
    k = permute(bytes_to_bits(key8), PC1)          # 56 bits
    c, d = k[:28], k[28:]
    subkeys = []
    for s in SHIFTS:
        c, d = rotl(c, s), rotl(d, s)
        subkeys.append(permute(c + d, PC2))        # 48 bits
    return subkeys

def feistel_f(r, subkey):
    """Fonction f : expansion, XOR, boites S, permutation P."""
    t = xor(permute(r, E), subkey)                 # 48 bits
    out = []
    for i in range(8):
        b = t[6*i:6*i+6]
        row = (b[0] << 1) | b[5]
        col = (b[1] << 3) | (b[2] << 2) | (b[3] << 1) | b[4]
        val = SBOX[i][row][col]
        out += [(val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1]
    return permute(out, P)

def des_block(block8, key8, decrypt=False, trace=None):
    """Chiffre ou dechiffre un bloc de 8 octets."""
    subkeys = generate_subkeys(key8)
    if decrypt:
        subkeys = subkeys[::-1]
    bits = permute(bytes_to_bits(block8), IP)
    l, r = bits[:32], bits[32:]
    if trace is not None:
        trace.append("IP  : L0=%s  R0=%s" % (bits_to_bytes(l).hex().upper(),
                                              bits_to_bytes(r).hex().upper()))
    for i in range(16):
        l, r = r, xor(l, feistel_f(r, subkeys[i]))
        if trace is not None:
            trace.append("Tour %2d : L=%s  R=%s" % (i + 1, bits_to_bytes(l).hex().upper(),
                                                   bits_to_bytes(r).hex().upper()))
    return bits_to_bytes(permute(r + l, FP))       # echange final puis IP^-1

# ------------------------------------------------------------------
# Mode ECB + bourrage PKCS7
# ------------------------------------------------------------------
def pad(data):
    n = 8 - len(data) % 8
    return data + bytes([n]) * n

def unpad(data):
    n = data[-1]
    if n < 1 or n > 8 or data[-n:] != bytes([n]) * n:
        raise ValueError("Bourrage invalide : cle incorrecte ou donnees corrompues.")
    return data[:-n]

def des_encrypt(plaintext, key8, trace=None):
    data = pad(plaintext)
    return b"".join(des_block(data[i:i+8], key8, False, trace if i == 0 else None)
                    for i in range(0, len(data), 8))

def des_decrypt(ciphertext, key8, trace=None):
    if len(ciphertext) == 0 or len(ciphertext) % 8:
        raise ValueError("Le chiffre doit etre un multiple de 8 octets.")
    data = b"".join(des_block(ciphertext[i:i+8], key8, True, trace if i == 0 else None)
                    for i in range(0, len(ciphertext), 8))
    return unpad(data)

def parse_key(text):
    """Cle : 8 caracteres ASCII ou 16 chiffres hexadecimaux."""
    text = text.strip()
    if len(text) == 16:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    key = text.encode("utf-8")
    if len(key) != 8:
        raise ValueError("La cle doit contenir 8 caracteres ou 16 chiffres hexadecimaux.")
    return key

# ------------------------------------------------------------------
# Interface graphique Tkinter
# ------------------------------------------------------------------
class DesApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("DES - Chiffrement / Dechiffrement")
        self.geometry("720x640")
        self.minsize(620, 560)
        pad_ = {"padx": 10, "pady": 4}

        ttk.Label(self, text="Algorithme DES (ECB, bourrage PKCS7)",
                  font=("Helvetica", 14, "bold")).pack(**pad_)

        ttk.Label(self, text="Cle (8 caracteres ou 16 chiffres hexa) :").pack(anchor="w", **pad_)
        self.key_var = tk.StringVar(value="133457799BBCDFF1")
        ttk.Entry(self, textvariable=self.key_var, font=("Courier", 11)).pack(fill="x", **pad_)

        ttk.Label(self, text="Message (clair pour chiffrer, hexa pour dechiffrer) :").pack(anchor="w", **pad_)
        self.input_txt = tk.Text(self, height=5, font=("Courier", 11))
        self.input_txt.pack(fill="x", **pad_)
        self.input_txt.insert("1.0", "Bonjour DES")

        bar = ttk.Frame(self)
        bar.pack(**pad_)
        ttk.Button(bar, text="Chiffrer", command=self.encrypt).grid(row=0, column=0, padx=5)
        ttk.Button(bar, text="Dechiffrer", command=self.decrypt).grid(row=0, column=1, padx=5)
        ttk.Button(bar, text="Resultat -> Entree", command=self.swap).grid(row=0, column=2, padx=5)
        ttk.Button(bar, text="Effacer", command=self.clear).grid(row=0, column=3, padx=5)

        ttk.Label(self, text="Resultat :").pack(anchor="w", **pad_)
        self.output_txt = tk.Text(self, height=4, font=("Courier", 11), state="disabled")
        self.output_txt.pack(fill="x", **pad_)

        ttk.Label(self, text="Detail des 16 tours (premier bloc) :").pack(anchor="w", **pad_)
        frame = ttk.Frame(self)
        frame.pack(fill="both", expand=True, **pad_)
        self.trace_txt = tk.Text(frame, height=10, font=("Courier", 10), state="disabled")
        sb = ttk.Scrollbar(frame, command=self.trace_txt.yview)
        self.trace_txt.configure(yscrollcommand=sb.set)
        self.trace_txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    # -- utilitaires d'affichage
    def _set(self, widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def encrypt(self):
        try:
            key = parse_key(self.key_var.get())
            msg = self.input_txt.get("1.0", "end-1c").encode("utf-8")
            trace = []
            cipher = des_encrypt(msg, key, trace)
            self._set(self.output_txt, cipher.hex().upper())
            self._set(self.trace_txt, "\n".join(trace))
        except Exception as e:
            messagebox.showerror("Erreur", str(e))

    def decrypt(self):
        try:
            key = parse_key(self.key_var.get())
            raw = "".join(self.input_txt.get("1.0", "end-1c").split())
            cipher = bytes.fromhex(raw)
            trace = []
            plain = des_decrypt(cipher, key, trace)
            self._set(self.output_txt, plain.decode("utf-8", errors="replace"))
            self._set(self.trace_txt, "\n".join(trace))
        except Exception as e:
            messagebox.showerror("Erreur", str(e))

    def swap(self):
        self.output_txt.configure(state="normal")
        res = self.output_txt.get("1.0", "end-1c")
        self.output_txt.configure(state="disabled")
        self.input_txt.delete("1.0", "end")
        self.input_txt.insert("1.0", res)

    def clear(self):
        self.input_txt.delete("1.0", "end")
        self._set(self.output_txt, "")
        self._set(self.trace_txt, "")


if __name__ == "__main__":
    DesApp().mainloop()