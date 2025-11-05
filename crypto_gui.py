
#!/usr/bin/env python3
"""
crypto_gui.py

Simple Tkinter GUI wrapper untuk fungsi enkripsi/dekripsi di crypto_app.py.
Syarat: taruh file ini di folder yang sama dengan crypto_app.py.
"""

import tkinter as tk
from tkinter import filedialog, messagebox
import os
import sys

# impor fungsi dari crypto_app (harus ada di folder yang sama)
# crypto_app.py yang kamu upload berisi fungsi: encrypt_file, decrypt_file, encrypt_text, decrypt_hex_to_text
try:
    from crypto_app import encrypt_file, decrypt_file, encrypt_text, decrypt_hex_to_text
except Exception as e:
    # Jika impor gagal, beri pesan yang jelas
    tk_root = tk.Tk()
    tk_root.withdraw()
    messagebox.showerror("Import Error", f"Gagal mengimpor crypto_app.py: {e}\nPastikan crypto_app.py ada di folder yang sama.")
    sys.exit(1)


def pilih_input():
    path = filedialog.askopenfilename()
    if path:
        entry_input.delete(0, tk.END)
        entry_input.insert(0, path)


def pilih_output_default_ext(default_ext):
    path = filedialog.asksaveasfilename(defaultextension=default_ext)
    if path:
        entry_output.delete(0, tk.END)
        entry_output.insert(0, path)


def enkripsi_file():
    infile = entry_input.get().strip()
    outfile = entry_output.get().strip()
    pwd = entry_pass.get()
    if not infile:
        messagebox.showwarning("Input kosong", "Pilih file input terlebih dahulu.")
        return
    if not outfile:
        # jika output kosong, buat nama default di folder input
        base = os.path.basename(infile)
        outfile = infile + ".enc"
        entry_output.delete(0, tk.END)
        entry_output.insert(0, outfile)

    try:
        encrypt_file(infile, outfile, pwd)
        messagebox.showinfo("Sukses", f"File berhasil dienkripsi:\n{outfile}")
    except Exception as e:
        messagebox.showerror("Error enkripsi", str(e))


def dekripsi_file():
    infile = entry_input.get().strip()
    outfile = entry_output.get().strip()
    pwd = entry_pass.get()
    if not infile:
        messagebox.showwarning("Input kosong", "Pilih file cipher (hex) terlebih dahulu.")
        return
    if not outfile:
        # default name: remove .enc if ada, atau _dec
        base = os.path.basename(infile)
        if base.endswith(".enc"):
            default_name = base[:-4]
        else:
            default_name = base + "_dec"
        outdir = os.path.dirname(infile) or "."
        outfile = os.path.join(outdir, default_name)
        entry_output.delete(0, tk.END)
        entry_output.insert(0, outfile)

    try:
        decrypt_file(infile, outfile, pwd)
        messagebox.showinfo("Sukses", f"File berhasil didekripsi:\n{outfile}")
    except Exception as e:
        messagebox.showerror("Error dekripsi", str(e))


def enkripsi_teks_popup():
    # minta teks via dialog sederhana (new window)
    def do_encrypt():
        txt = text_box.get("1.0", tk.END).rstrip("\n")
        pwd = pwd_entry.get()
        if txt == "":
            messagebox.showwarning("Kosong", "Masukkan plaintext terlebih dahulu.")
            return
        try:
            hx = encrypt_text(txt, pwd)
            # tampilkan hex di kotak hasil (copyable)
            result_box.config(state="normal")
            result_box.delete("1.0", tk.END)
            result_box.insert("1.0", hx)
            result_box.config(state="disabled")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    win = tk.Toplevel(root)
    win.title("Encrypt teks → hex")
    tk.Label(win, text="Plaintext:").pack(anchor="w", padx=8, pady=(6,0))
    text_box = tk.Text(win, height=6, width=60)
    text_box.pack(padx=8, pady=4)
    tk.Label(win, text="Password:").pack(anchor="w", padx=8)
    pwd_entry = tk.Entry(win, show="*")
    pwd_entry.pack(padx=8, pady=(0,8), fill="x")
    tk.Button(win, text="ENKRIPSI", command=do_encrypt).pack(pady=(0,8))

    tk.Label(win, text="Hasil (hex):").pack(anchor="w", padx=8)
    result_box = tk.Text(win, height=6, width=60, state="disabled")
    result_box.pack(padx=8, pady=(0,8))


def dekripsi_hex_popup():
    def do_decrypt():
        hx = text_box.get("1.0", tk.END).strip()
        pwd = pwd_entry.get()
        if hx == "":
            messagebox.showwarning("Kosong", "Masukkan hex ciphertext terlebih dahulu.")
            return
        try:
            pt = decrypt_hex_to_text(hx, pwd)
            result_box.config(state="normal")
            result_box.delete("1.0", tk.END)
            result_box.insert("1.0", pt)
            result_box.config(state="disabled")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    win = tk.Toplevel(root)
    win.title("Decrypt hex → teks")
    tk.Label(win, text="Hex (salt||iv||ciphertext):").pack(anchor="w", padx=8, pady=(6,0))
    text_box = tk.Text(win, height=6, width=60)
    text_box.pack(padx=8, pady=4)
    tk.Label(win, text="Password:").pack(anchor="w", padx=8)
    pwd_entry = tk.Entry(win, show="*")
    pwd_entry.pack(padx=8, pady=(0,8), fill="x")
    tk.Button(win, text="DEKRIPSI", command=do_decrypt).pack(pady=(0,8))

    tk.Label(win, text="Hasil (plaintext):").pack(anchor="w", padx=8)
    result_box = tk.Text(win, height=6, width=60, state="disabled")
    result_box.pack(padx=8, pady=(0,8))


# --- Main window ---
root = tk.Tk()
root.title("Aplikasi Kriptografi AES-256 - GUI")
root.resizable(False, False)

frm = tk.Frame(root, padx=12, pady=12)
frm.pack()

tk.Label(frm, text="File Input:").grid(row=0, column=0, sticky="e")
entry_input = tk.Entry(frm, width=50)
entry_input.grid(row=0, column=1, padx=6, pady=4)
tk.Button(frm, text="Browse...", command=pilih_input).grid(row=0, column=2)

tk.Label(frm, text="File Output:").grid(row=1, column=0, sticky="e")
entry_output = tk.Entry(frm, width=50)
entry_output.grid(row=1, column=1, padx=6, pady=4)
tk.Button(frm, text="Save as...", command=lambda: pilih_output_default_ext(".enc")).grid(row=1, column=2)

tk.Label(frm, text="Password:").grid(row=2, column=0, sticky="e")
entry_pass = tk.Entry(frm, width=50, show="*")
entry_pass.grid(row=2, column=1, padx=6, pady=4)

btn_enc = tk.Button(frm, text="ENKRIPSI", width=18, command=enkripsi_file, bg="#cfeecd")
btn_enc.grid(row=3, column=1, sticky="w", pady=(8,0))
btn_dec = tk.Button(frm, text="DEKRIPSI", width=18, command=dekripsi_file, bg="#ffd6d6")
btn_dec.grid(row=3, column=1, sticky="e", pady=(8,0))

# tambahan: tombol teks <-> hex
tk.Button(frm, text="Encrypt teks → hex", command=enkripsi_teks_popup).grid(row=4, column=1, sticky="w", pady=(10,0))
tk.Button(frm, text="Decrypt hex → teks", command=dekripsi_hex_popup).grid(row=4, column=1, sticky="e", pady=(10,0))

root.mainloop()
