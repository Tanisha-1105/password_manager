"""Tkinter GUI for the Password Manager project."""

from __future__ import annotations

import base64
import tkinter as tk
from tkinter import messagebox, ttk

from database import (
	DEFAULT_USERNAME,
	add_password,
	authenticate_user,
	delete_password,
	get_all_passwords,
	initialize_database,
	search_passwords,
	update_password,
)
from encryption import InvalidToken, decrypt_password, derive_key, encrypt_password
from password_generator import generate_password


class PasswordManagerApp:
	"""Main application class that controls the login and dashboard screens."""

	def __init__(self) -> None:
		initialize_database()

		self.root = tk.Tk()
		self.root.title("Password Manager")
		self.root.geometry("1050x700")
		self.root.minsize(980, 650)
		self.root.configure(bg="#f4f7fb")

		self.fernet_key: bytes | None = None
		self.selected_record_id: int | None = None

		self.login_frame: ttk.Frame | None = None
		self.main_frame: ttk.Frame | None = None
		self.tree: ttk.Treeview | None = None

		self.website_var = tk.StringVar()
		self.username_var = tk.StringVar()
		self.password_var = tk.StringVar()
		self.search_var = tk.StringVar()
		self.login_username_var = tk.StringVar(value=DEFAULT_USERNAME)
		self.login_password_var = tk.StringVar()

		self._configure_styles()
		self.show_login_screen()

	def _configure_styles(self) -> None:
		style = ttk.Style()
		style.theme_use("clam")

		style.configure("App.TFrame", background="#f4f7fb")
		style.configure("Header.TFrame", background="#1f3c88")
		style.configure("Card.TFrame", background="#ffffff")
		style.configure("App.TLabel", background="#f4f7fb", font=("Segoe UI", 10))
		style.configure("Header.TLabel", background="#1f3c88", foreground="#ffffff", font=("Segoe UI", 20, "bold"))
		style.configure("SubHeader.TLabel", background="#1f3c88", foreground="#dbe7ff", font=("Segoe UI", 10))
		style.configure("Card.TLabel", background="#ffffff", font=("Segoe UI", 10))
		style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"), padding=8)
		style.map("Accent.TButton", background=[("active", "#17306d")], foreground=[("active", "white")])
		style.configure("Treeview", rowheight=28, font=("Segoe UI", 10))
		style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))

	def run(self) -> None:
		self.root.mainloop()

	def _clear_window(self) -> None:
		for widget in self.root.winfo_children():
			widget.destroy()

	def show_login_screen(self) -> None:
		self._clear_window()

		outer = ttk.Frame(self.root, style="App.TFrame", padding=30)
		outer.pack(fill="both", expand=True)

		card = ttk.Frame(outer, style="Card.TFrame", padding=30)
		card.place(relx=0.5, rely=0.5, anchor="center")

		title = ttk.Label(card, text="Password Manager", font=("Segoe UI", 24, "bold"), background="#ffffff")
		subtitle = ttk.Label(
			card,
			text="Log in to access your encrypted password vault.",
			font=("Segoe UI", 10),
			background="#ffffff",
		)

		ttk.Label(card, text="Username", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=(18, 6))
		username_entry = ttk.Entry(card, textvariable=self.login_username_var, width=34)

		ttk.Label(card, text="Password", style="Card.TLabel").grid(row=4, column=0, sticky="w", pady=(12, 6))
		password_entry = ttk.Entry(card, textvariable=self.login_password_var, width=34, show="*")

		login_button = ttk.Button(card, text="Login", style="Accent.TButton", command=self.login)

		hint = ttk.Label(
			card,
			text="Default account: admin / admin123",
			background="#ffffff",
			foreground="#666666",
		)

		title.grid(row=0, column=0, sticky="w")
		subtitle.grid(row=1, column=0, sticky="w", pady=(6, 8))
		username_entry.grid(row=3, column=0, sticky="ew")
		password_entry.grid(row=5, column=0, sticky="ew")
		login_button.grid(row=6, column=0, sticky="ew", pady=(18, 8))
		hint.grid(row=7, column=0, sticky="w")

		card.columnconfigure(0, weight=1)
		username_entry.focus_set()

		self.login_frame = card
		self.root.bind("<Return>", lambda _event: self.login())

	def login(self) -> None:
		username = self.login_username_var.get().strip()
		password = self.login_password_var.get().strip()

		if not username or not password:
			messagebox.showerror("Login Error", "Please enter both username and password.")
			return

		try:
			user = authenticate_user(username, password)
		except RuntimeError as exc:
			messagebox.showerror("Database Error", str(exc))
			return

		if user is None:
			messagebox.showerror("Login Failed", "Invalid username or password.")
			return

		self.fernet_key = derive_key(password, base64.urlsafe_b64decode(user["salt"]))
		self.show_main_screen()

	def show_main_screen(self) -> None:
		self.root.unbind("<Return>")
		self._clear_window()

		self.main_frame = ttk.Frame(self.root, style="App.TFrame", padding=16)
		self.main_frame.pack(fill="both", expand=True)

		header = ttk.Frame(self.main_frame, style="Header.TFrame", padding=(18, 14))
		header.pack(fill="x", pady=(0, 16))

		ttk.Label(header, text="Password Manager", style="Header.TLabel").pack(anchor="w")
		ttk.Label(
			header,
			text="Add, search, update, delete, and decrypt passwords in one place.",
			style="SubHeader.TLabel",
		).pack(anchor="w", pady=(4, 0))

		content = ttk.Frame(self.main_frame, style="App.TFrame")
		content.pack(fill="both", expand=True)

		left_panel = ttk.Frame(content, style="Card.TFrame", padding=16)
		left_panel.pack(side="left", fill="y", padx=(0, 12))

		right_panel = ttk.Frame(content, style="Card.TFrame", padding=16)
		right_panel.pack(side="right", fill="both", expand=True)

		self._build_form(left_panel)
		self._build_search_bar(right_panel)
		self._build_treeview(right_panel)
		self.refresh_passwords()

	def _build_form(self, parent: ttk.Frame) -> None:
		ttk.Label(parent, text="Website", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 6))
		ttk.Entry(parent, textvariable=self.website_var, width=32).grid(row=1, column=0, sticky="ew", pady=(0, 12))

		ttk.Label(parent, text="Username", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=(0, 6))
		ttk.Entry(parent, textvariable=self.username_var, width=32).grid(row=3, column=0, sticky="ew", pady=(0, 12))

		ttk.Label(parent, text="Password", style="Card.TLabel").grid(row=4, column=0, sticky="w", pady=(0, 6))
		ttk.Entry(parent, textvariable=self.password_var, width=32, show="*").grid(row=5, column=0, sticky="ew", pady=(0, 14))

		button_frame = ttk.Frame(parent, style="Card.TFrame")
		button_frame.grid(row=6, column=0, sticky="ew")

		ttk.Button(button_frame, text="Add", style="Accent.TButton", command=self.add_record).grid(row=0, column=0, sticky="ew", padx=(0, 6), pady=(0, 6))
		ttk.Button(button_frame, text="Update", style="Accent.TButton", command=self.update_selected_record).grid(row=0, column=1, sticky="ew", padx=(0, 6), pady=(0, 6))
		ttk.Button(button_frame, text="Delete", style="Accent.TButton", command=self.delete_selected_record).grid(row=0, column=2, sticky="ew", pady=(0, 6))
		ttk.Button(button_frame, text="Clear", command=self.clear_form).grid(row=1, column=0, sticky="ew", padx=(0, 6), pady=(0, 6))
		ttk.Button(button_frame, text="Generate", command=self.open_generator_window).grid(row=1, column=1, sticky="ew", padx=(0, 6), pady=(0, 6))
		ttk.Button(button_frame, text="Show All", command=self.refresh_passwords).grid(row=1, column=2, sticky="ew", pady=(0, 6))

		button_frame.columnconfigure((0, 1, 2), weight=1)
		parent.columnconfigure(0, weight=1)

	def _build_search_bar(self, parent: ttk.Frame) -> None:
		search_frame = ttk.Frame(parent, style="Card.TFrame")
		search_frame.pack(fill="x", pady=(0, 12))

		ttk.Entry(search_frame, textvariable=self.search_var).pack(side="left", fill="x", expand=True, padx=(0, 8))
		ttk.Button(search_frame, text="Search Website", command=self.search_records).pack(side="left")

	def _build_treeview(self, parent: ttk.Frame) -> None:
		tree_frame = ttk.Frame(parent, style="Card.TFrame")
		tree_frame.pack(fill="both", expand=True)

		columns = ("id", "website", "username", "password")
		self.tree = ttk.Treeview(tree_frame, columns=columns, show="headings", selectmode="browse")
		self.tree.heading("id", text="ID")
		self.tree.heading("website", text="Website")
		self.tree.heading("username", text="Username")
		self.tree.heading("password", text="Password")

		self.tree.column("id", width=60, anchor="center")
		self.tree.column("website", width=180, anchor="w")
		self.tree.column("username", width=180, anchor="w")
		self.tree.column("password", width=240, anchor="w")

		scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
		self.tree.configure(yscrollcommand=scrollbar.set)
		self.tree.pack(side="left", fill="both", expand=True)
		scrollbar.pack(side="right", fill="y")
		self.tree.bind("<<TreeviewSelect>>", self.on_tree_select)

	def _require_key(self) -> bytes:
		if self.fernet_key is None:
			raise RuntimeError("Encryption key is not available. Please log in again.")
		return self.fernet_key

	def clear_form(self) -> None:
		self.website_var.set("")
		self.username_var.set("")
		self.password_var.set("")
		self.selected_record_id = None
		if self.tree is not None:
			self.tree.selection_remove(self.tree.selection())

	def refresh_passwords(self) -> None:
		self._load_records(get_all_passwords())

	def search_records(self) -> None:
		term = self.search_var.get().strip()
		if not term:
			messagebox.showinfo("Search", "Enter a website name to search.")
			return
		self._load_records(search_passwords(term))

	def _load_records(self, records) -> None:
		if self.tree is None:
			return

		for item in self.tree.get_children():
			self.tree.delete(item)

		key = self._require_key()
		for record in records:
			try:
				plain_password = decrypt_password(record["password"], key)
			except InvalidToken:
				plain_password = "[Unable to decrypt]"
			self.tree.insert("", "end", values=(record["id"], record["website"], record["username"], plain_password))

	def add_record(self) -> None:
		website = self.website_var.get().strip()
		username = self.username_var.get().strip()
		password = self.password_var.get().strip()

		if not website or not username or not password:
			messagebox.showerror("Validation Error", "Please fill in all fields before saving.")
			return

		try:
			encrypted = encrypt_password(password, self._require_key())
			add_password(website, username, encrypted)
		except RuntimeError as exc:
			messagebox.showerror("Save Error", str(exc))
			return

		messagebox.showinfo("Success", "Password saved successfully.")
		self.clear_form()
		self.refresh_passwords()

	def on_tree_select(self, _event) -> None:
		if self.tree is None:
			return

		selected = self.tree.selection()
		if not selected:
			return

		values = self.tree.item(selected[0], "values")
		self.selected_record_id = int(values[0])
		self.website_var.set(values[1])
		self.username_var.set(values[2])
		self.password_var.set(values[3])

	def update_selected_record(self) -> None:
		if self.selected_record_id is None:
			messagebox.showinfo("Update", "Select a password record from the table first.")
			return

		website = self.website_var.get().strip()
		username = self.username_var.get().strip()
		password = self.password_var.get().strip()

		if not website or not username or not password:
			messagebox.showerror("Validation Error", "All fields are required to update the record.")
			return

		try:
			encrypted = encrypt_password(password, self._require_key())
			update_password(self.selected_record_id, website, username, encrypted)
		except RuntimeError as exc:
			messagebox.showerror("Update Error", str(exc))
			return

		messagebox.showinfo("Success", "Password updated successfully.")
		self.clear_form()
		self.refresh_passwords()

	def delete_selected_record(self) -> None:
		if self.selected_record_id is None:
			messagebox.showinfo("Delete", "Select a password record from the table first.")
			return

		confirm = messagebox.askyesno("Delete", "Are you sure you want to delete this password?")
		if not confirm:
			return

		try:
			delete_password(self.selected_record_id)
		except RuntimeError as exc:
			messagebox.showerror("Delete Error", str(exc))
			return

		messagebox.showinfo("Success", "Password deleted successfully.")
		self.clear_form()
		self.refresh_passwords()

	def open_generator_window(self) -> None:
		generator_window = tk.Toplevel(self.root)
		generator_window.title("Password Generator")
		generator_window.resizable(False, False)
		generator_window.configure(bg="#f4f7fb")

		frame = ttk.Frame(generator_window, padding=18)
		frame.pack(fill="both", expand=True)

		length_var = tk.IntVar(value=16)
		upper_var = tk.BooleanVar(value=True)
		lower_var = tk.BooleanVar(value=True)
		digit_var = tk.BooleanVar(value=True)
		symbol_var = tk.BooleanVar(value=True)
		result_var = tk.StringVar()

		ttk.Label(frame, text="Password Length").grid(row=0, column=0, sticky="w")
		ttk.Spinbox(frame, from_=8, to=64, textvariable=length_var, width=10).grid(row=0, column=1, sticky="w", padx=(10, 0))

		ttk.Checkbutton(frame, text="Uppercase", variable=upper_var).grid(row=1, column=0, sticky="w", pady=(10, 0))
		ttk.Checkbutton(frame, text="Lowercase", variable=lower_var).grid(row=1, column=1, sticky="w", pady=(10, 0))
		ttk.Checkbutton(frame, text="Digits", variable=digit_var).grid(row=2, column=0, sticky="w")
		ttk.Checkbutton(frame, text="Symbols", variable=symbol_var).grid(row=2, column=1, sticky="w")

		ttk.Entry(frame, textvariable=result_var, width=42).grid(row=3, column=0, columnspan=2, sticky="ew", pady=(12, 10))

		def generate_and_fill() -> None:
			try:
				result = generate_password(
					length=length_var.get(),
					use_uppercase=upper_var.get(),
					use_lowercase=lower_var.get(),
					use_digits=digit_var.get(),
					use_symbols=symbol_var.get(),
				)
			except ValueError as exc:
				messagebox.showerror("Generator Error", str(exc), parent=generator_window)
				return
			result_var.set(result)

		def use_password() -> None:
			if not result_var.get():
				messagebox.showinfo("Generator", "Generate a password first.", parent=generator_window)
				return
			self.password_var.set(result_var.get())
			generator_window.destroy()

		ttk.Button(frame, text="Generate", command=generate_and_fill).grid(row=4, column=0, sticky="ew", pady=(0, 8))
		ttk.Button(frame, text="Use Password", command=use_password).grid(row=4, column=1, sticky="ew", pady=(0, 8))

		frame.columnconfigure(0, weight=1)
		frame.columnconfigure(1, weight=1)

	def mainloop(self) -> None:
		self.run()


def main() -> None:
	app = PasswordManagerApp()
	app.mainloop()


if __name__ == "__main__":
	main()
