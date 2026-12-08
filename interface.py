import customtkinter as ctk
import os, secrets, tempfile
from datetime import datetime
from tkinter import filedialog, messagebox

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

app = ctk.CTk()
app.title("Secure File Vault")
app.geometry("900x850")
app.resizable(False, False)

selected_file = ""
GREEN = "#20C997"


# ---------- Helpers ----------
def update_status(text, color="#A0A0A0"):
    status_label.configure(text=text, text_color=color)


def add_history(action):
    history_box.configure(state="normal")
    history_box.insert("end", f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {action}\n")
    history_box.see("end")
    history_box.configure(state="disabled")


def derive_key(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)
    return kdf.derive(password.encode("utf-8"))


def write_file_safely(output_file, data):
    """Write to a temp file first, then replace the destination."""
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=os.path.dirname(output_file), delete=False
        ) as temp_file:
            temp_path = temp_file.name
            temp_file.write(data)
        os.replace(temp_path, output_file)
    except Exception:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)
        raise


def choose_file():
    global selected_file
    path = filedialog.askopenfilename(title="Select a File")
    if not path:
        return
    selected_file = path
    file_label.configure(text=path)
    update_status("File selected successfully", GREEN)
    add_history(f"File selected: {os.path.basename(path)}")


# ---------- Validation ----------
def validate(encrypting):
    """Run all checks. Returns the password, or None if something is wrong."""
    is_enc = selected_file.lower().endswith(".enc")
    what = "a file" if encrypting else "an encrypted file"
    warn, err = messagebox.showwarning, messagebox.showerror

    # (condition, status text, messagebox function, title, message)
    checks = [
        (not selected_file, f"Please choose {what} first", warn,
         "Missing File", f"Please choose {what} first."),
        (not os.path.isfile(selected_file), "Selected file does not exist", err,
         "File Error", "The selected file could not be found."),
        (encrypting and is_enc, "Invalid file selection", warn,
         "Invalid File", "Please select an original file, not an encrypted file."),
        (not encrypting and not is_enc, "Please select a .enc file", warn,
         "Invalid File", "Please select an encrypted .enc file."),
    ]
    for condition, status, box, title, msg in checks:
        if condition:
            update_status(status, "red")
            box(title, msg)
            return None

    password = password_entry.get()
    if not password:
        update_status("Please enter a password", "red")
        warn("Missing Password", "Please enter your password.")
        return None
    return password


# ---------- Error handling ----------
def handle_error(e, action):
    name = os.path.basename(selected_file)
    verb = action.lower()

    if isinstance(e, InvalidTag):
        status, hist = "Wrong password or corrupted file!", "rejected"
        msg = "Wrong password or corrupted file!"
        title = "Decryption Failed"
    elif isinstance(e, ValueError) and action == "Decryption":
        status, hist = "Invalid or corrupted encrypted file", "failed"
        msg, title = "The encrypted file is empty or corrupted.", "Decryption Error"
    elif isinstance(e, OSError):
        status, hist = "File operation failed", "failed"
        msg = "Unable to read or save the file. Check file permissions and try again."
        title = f"{action} Error"
    else:
        status, hist = f"{action} failed!", "failed"
        msg, title = f"An unexpected error occurred during {verb}.", f"{action} Error"

    update_status(status, "red")
    add_history(f"{action} {hist}: {name}")
    messagebox.showerror(title, msg)


# ---------- Encrypt / Decrypt (one function for both) ----------
def process(encrypting):
    action = "Encryption" if encrypting else "Decryption"
    password = validate(encrypting)
    if password is None:
        return

    # Decide the output filename
    if encrypting:
        output_file = selected_file + ".enc"
    else:
        root, ext = os.path.splitext(selected_file[:-4])
        output_file = root + "_decrypted" + ext

    if os.path.exists(output_file) and not messagebox.askyesno(
        "Confirm Overwrite", "This file already exists. Do you want to replace it?"
    ):
        return

    try:
        with open(selected_file, "rb") as f:
            data = f.read()

        if encrypting:
            salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
            aesgcm = AESGCM(derive_key(password, salt))
            result = salt + nonce + aesgcm.encrypt(nonce, data, None)
        else:
            if len(data) < 44:
                raise ValueError("The encrypted file is empty or corrupted.")
            salt, nonce, ciphertext = data[:16], data[16:28], data[28:]
            result = AESGCM(derive_key(password, salt)).decrypt(nonce, ciphertext, None)

        write_file_safely(output_file, result)

        done = "encrypted" if encrypting else "restored"
        update_status(f"File {'encrypted' if encrypting else 'decrypted'} successfully!", GREEN)
        add_history(f"{action} successful: {os.path.basename(selected_file)}")
        messagebox.showinfo(
            f"{action} Successful",
            f"Your file was {done} successfully!\n\nSaved as:\n{output_file}",
        )
    except Exception as e:
        handle_error(e, action)


# ---------- GUI ----------
ctk.CTkLabel(app, text="SECURE FILE VAULT", font=("Arial", 28, "bold")).pack(pady=(25, 10))
ctk.CTkLabel(app, text="AES-256-GCM FILE ENCRYPTION SYSTEM", font=("Arial", 14)).pack(pady=5)
ctk.CTkLabel(app, text="Your files. Your privacy. Your security.", font=("Arial", 16)).pack(pady=15)

ctk.CTkButton(app, text="Choose File", command=choose_file, width=200, height=40).pack(pady=12)

file_label = ctk.CTkLabel(app, text="No file selected", wraplength=750)
file_label.pack(pady=8)

ctk.CTkLabel(app, text="Enter Password", font=("Arial", 14, "bold")).pack(pady=(15, 5))
password_entry = ctk.CTkEntry(
    app, width=300, height=40, placeholder_text="Enter your password", show="*"
)
password_entry.pack(pady=8)

buttons_frame = ctk.CTkFrame(app, fg_color="transparent")
buttons_frame.pack(pady=18)

ctk.CTkButton(
    buttons_frame, text="Encrypt File", command=lambda: process(True),
    width=180, height=45, fg_color="#16804A", hover_color="#116438"
).pack(side="left", padx=10)

ctk.CTkButton(
    buttons_frame, text="Decrypt File", command=lambda: process(False),
    width=180, height=45, fg_color="#245D9C", hover_color="#194675"
).pack(side="left", padx=10)

status_label = ctk.CTkLabel(
    app, text="Ready to protect your files", font=("Arial", 14), text_color="#A0A0A0"
)
status_label.pack(pady=12)

ctk.CTkLabel(app, text="ACTIVITY HISTORY", font=("Arial", 18, "bold")).pack(pady=(15, 8))
history_box = ctk.CTkTextbox(app, width=750, height=150, font=("Consolas", 12))
history_box.pack(pady=5)
history_box.insert("end", "Secure File Vault started.\n")
history_box.configure(state="disabled")

app.mainloop()