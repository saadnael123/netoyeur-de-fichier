"""
Nettoyeur : analyse tes fichiers et applications et te suggère quoi supprimer.
Windows 10/11, Python 3.8+, aucune installation supplémentaire.
Lancement : double-clic sur nettoyeur.py (ou: python nettoyeur.py)

Sécurité : rien n'est supprimé automatiquement. Les fichiers vont à la
CORBEILLE (récupérables) et seulement après ta confirmation.
"""
import os, time, threading, queue, hashlib, ctypes, subprocess
from ctypes import wintypes
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

IS_WIN = os.name == "nt"
MIN_SIZE = 1 * 1024 * 1024          # ignore les fichiers < 1 Mo
OLD_DAYS = 365                      # "ancien" = pas touché depuis 1 an
SKIP_DIRS = {"$recycle.bin", "system volume information", "windows",
             "program files", "program files (x86)", "programdata",
             "appdata", ".git", "node_modules"}
JUNK_EXT = {".exe", ".msi", ".iso", ".zip", ".rar", ".7z", ".torrent"}


def fmt(n):
    for u in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024 or u == "To":
            return f"{n:.0f} {u}" if u == "o" else f"{n:.1f} {u}"
        n /= 1024


# ---------- Corbeille Windows ----------
class SHFILEOPSTRUCT(ctypes.Structure):
    _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT),
                ("pFrom", wintypes.LPCWSTR), ("pTo", wintypes.LPCWSTR),
                ("fFlags", ctypes.c_ushort), ("aborted", wintypes.BOOL),
                ("maps", ctypes.c_void_p), ("title", wintypes.LPCWSTR)]


def to_trash(path):
    if not IS_WIN:
        raise OSError("Corbeille disponible uniquement sous Windows")
    op = SHFILEOPSTRUCT()
    op.wFunc = 3                        # FO_DELETE
    op.pFrom = os.path.abspath(path) + "\0"
    op.fFlags = 0x40 | 0x10 | 0x4       # UNDO + sans confirmation + silencieux
    if ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op)) != 0 or op.aborted:
        raise OSError("Impossible de supprimer (fichier utilisé ?)")


def size_of(path):
    if os.path.isfile(path):
        return os.path.getsize(path)
    total = 0
    for r, _, fs in os.walk(path):
        for f in fs:
            try:
                total += os.path.getsize(os.path.join(r, f))
            except OSError:
                pass
    return total


# ---------- Analyses ----------
def scan_files(root, status):
    files, n = [], 0
    for r, dirs, fs in os.walk(root):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
        for f in fs:
            p = os.path.join(r, f)
            n += 1
            if n % 500 == 0:
                status(f"Analyse… {n} fichiers vus")
            try:
                st = os.stat(p)
            except OSError:
                continue
            if st.st_size >= MIN_SIZE:
                files.append((p, st.st_size, max(st.st_atime, st.st_mtime)))
    return files


def file_hash(p, full):
    h = hashlib.blake2b()
    size = os.path.getsize(p)
    with open(p, "rb") as f:
        if full:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        else:
            for off in (0, size // 2, max(size - (1 << 20), 0)):
                f.seek(off)
                h.update(f.read(1 << 20))
    return h.digest()


def find_duplicates(files, status):
    by_size = {}
    for p, s, t in files:
        by_size.setdefault(s, []).append((p, t))
    groups = []
    for s, items in by_size.items():
        if len(items) < 2:
            continue
        status(f"Doublons : comparaison de {len(items)} fichiers de {fmt(s)}")
        stage = {}
        for p, t in items:
            try:
                stage.setdefault(file_hash(p, False), []).append((p, t))
            except OSError:
                pass
        for cand in stage.values():
            if len(cand) < 2:
                continue
            full = {}
            for p, t in cand:
                try:
                    full.setdefault(file_hash(p, True), []).append((p, t))
                except OSError:
                    pass
            groups += [(s, g) for g in full.values() if len(g) > 1]
    return groups


def junk_locations():
    home = os.path.expanduser("~")
    loc = os.environ.get("LOCALAPPDATA", "")
    dirs = [os.environ.get("TEMP", ""), os.path.join(loc, "Temp"),
            r"C:\Windows\Temp",
            os.path.join(loc, r"Google\Chrome\User Data\Default\Cache"),
            os.path.join(loc, r"Microsoft\Edge\User Data\Default\Cache"),
            os.path.join(loc, "CrashDumps")]
    seen, out = set(), []
    for d in dirs:
        if d and os.path.isdir(d) and d.lower() not in seen:
            seen.add(d.lower())
            try:
                for name in os.listdir(d):
                    p = os.path.join(d, name)
                    out.append((p, size_of(p), "Fichier temporaire / cache"))
            except OSError:
                pass
    dl = os.path.join(home, "Downloads")
    if os.path.isdir(dl):
        for name in os.listdir(dl):
            p = os.path.join(dl, name)
            if os.path.isfile(p) and os.path.splitext(name)[1].lower() in JUNK_EXT:
                out.append((p, os.path.getsize(p),
                            "Installateur / archive dans Téléchargements"))
    return out


def list_apps():
    if not IS_WIN:
        return []
    import winreg
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    roots = [(winreg.HKEY_LOCAL_MACHINE, base),
             (winreg.HKEY_LOCAL_MACHINE, base.replace("SOFTWARE\\", "SOFTWARE\\WOW6432Node\\")),
             (winreg.HKEY_CURRENT_USER, base)]
    apps, seen = [], set()
    for hive, path in roots:
        try:
            k = winreg.OpenKey(hive, path)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(k)[0]):
            try:
                sk = winreg.OpenKey(k, winreg.EnumKey(k, i))
            except OSError:
                continue

            def g(n):
                try:
                    return winreg.QueryValueEx(sk, n)[0]
                except OSError:
                    return None
            name, cmd = g("DisplayName"), g("UninstallString")
            if not name or not cmd or g("SystemComponent") == 1 or name in seen:
                continue
            seen.add(name)
            size = int(g("EstimatedSize") or 0) * 1024
            date = str(g("InstallDate") or "")
            reasons = []
            if size >= 2 * 1024 ** 3:
                reasons.append("très volumineuse")
            elif size >= 500 * 1024 ** 2:
                reasons.append("volumineuse")
            if len(date) == 8 and date.isdigit():
                age = (time.time() - time.mktime(time.strptime(date, "%Y%m%d"))) / 86400
                if age > 730:
                    reasons.append(f"installée depuis {int(age // 365)} ans")
            apps.append((name, size, ", ".join(reasons) or "—", cmd))
    return sorted(apps, key=lambda a: -a[1])


# ---------- Interface ----------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Nettoyeur — quoi supprimer ?")
        self.geometry("1000x620")
        self.q = queue.Queue()
        self.app_cmds = {}

        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        self.root_var = tk.StringVar(value=os.path.expanduser("~"))
        ttk.Label(top, text="Dossier à analyser :").pack(side="left")
        ttk.Entry(top, textvariable=self.root_var, width=50).pack(side="left", padx=6)
        ttk.Button(top, text="Parcourir…", command=self.browse).pack(side="left")
        self.go = ttk.Button(top, text="▶ Analyser", command=self.start)
        self.go.pack(side="left", padx=8)
        self.status = ttk.Label(top, text="Prêt.")
        self.status.pack(side="left")

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=8)
        self.trees = {}
        for key, title in (("big", "Gros fichiers"), ("dup", "Doublons"),
                           ("old", "Fichiers oubliés"), ("junk", "Temp & téléchargements"),
                           ("apps", "Applications")):
            fr = ttk.Frame(self.nb)
            self.nb.add(fr, text=title)
            t = ttk.Treeview(fr, columns=("size", "why"), selectmode="extended")
            t.heading("#0", text="Nom / chemin")
            t.heading("size", text="Taille")
            t.heading("why", text="Pourquoi")
            t.column("#0", width=480)
            t.column("size", width=90, anchor="e")
            t.column("why", width=330)
            sb = ttk.Scrollbar(fr, command=t.yview)
            t.configure(yscrollcommand=sb.set)
            t.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            self.trees[key] = t

        bar = ttk.Frame(self, padding=8)
        bar.pack(fill="x")
        ttk.Button(bar, text="🗑 Mettre la sélection à la corbeille",
                   command=self.trash_selected).pack(side="left")
        ttk.Button(bar, text="📂 Ouvrir l'emplacement",
                   command=self.open_loc).pack(side="left", padx=6)
        ttk.Button(bar, text="⚙ Désinstaller l'app sélectionnée",
                   command=self.uninstall).pack(side="left")
        self.total = ttk.Label(bar, text="")
        self.total.pack(side="right")
        self.after(150, self.poll)

    def browse(self):
        d = filedialog.askdirectory(initialdir=self.root_var.get())
        if d:
            self.root_var.set(d)

    def start(self):
        for t in self.trees.values():
            t.delete(*t.get_children())
        self.go.state(["disabled"])
        threading.Thread(target=self.work, daemon=True).start()

    def work(self):
        st = lambda m: self.q.put(("status", m))
        try:
            files = scan_files(self.root_var.get(), st)
            self.q.put(("big", sorted(files, key=lambda f: -f[1])[:200]))
            cutoff = time.time() - OLD_DAYS * 86400
            self.q.put(("old", sorted([f for f in files if f[2] < cutoff],
                                      key=lambda f: -f[1])[:300]))
            self.q.put(("dup", find_duplicates(files, st)))
            st("Recherche des fichiers temporaires…")
            self.q.put(("junk", sorted(junk_locations(), key=lambda j: -j[1])))
            self.q.put(("apps", list_apps()))
        except Exception as e:
            st(f"Erreur : {e}")
        self.q.put(("done", None))

    def poll(self):
        try:
            while True:
                kind, data = self.q.get_nowait()
                if kind == "status":
                    self.status.config(text=data)
                elif kind == "done":
                    self.go.state(["!disabled"])
                    self.status.config(text="Analyse terminée. Sélectionne puis supprime.")
                else:
                    self.fill(kind, data)
        except queue.Empty:
            pass
        self.after(150, self.poll)

    def fill(self, kind, data):
        t = self.trees[kind]
        if kind in ("big", "old"):
            for p, s, ts in data:
                days = int((time.time() - ts) / 86400)
                why = f"Pas touché depuis {days} jours" if kind == "old" else \
                    f"Dernière activité il y a {days} jours"
                t.insert("", "end", iid=p, text=p, values=(fmt(s), why))
        elif kind == "dup":
            for n, (s, grp) in enumerate(sorted(data, key=lambda g: -g[0] * len(g[1])), 1):
                grp.sort(key=lambda x: (x[1], len(x[0])))   # garde le plus ancien
                for i, (p, _) in enumerate(grp):
                    t.insert("", "end", iid=p, text=p, values=(
                        fmt(s), f"Groupe {n} : {len(grp)} copies identiques"
                        + (" — à garder" if i == 0 else " — copie en trop")))
                    if i > 0:
                        t.selection_add(p)
        elif kind == "junk":
            for p, s, why in data:
                t.insert("", "end", iid=p, text=p, values=(fmt(s), why))
        elif kind == "apps":
            for i, (name, s, why, cmd) in enumerate(data):
                iid = f"app{i}"
                self.app_cmds[iid] = cmd
                t.insert("", "end", iid=iid, text=name,
                         values=(fmt(s) if s else "?", why))

    def current(self):
        key = list(self.trees)[self.nb.index(self.nb.select())]
        return key, self.trees[key]

    def trash_selected(self):
        key, t = self.current()
        if key == "apps":
            return messagebox.showinfo("Applications", "Utilise « Désinstaller ».")
        sel = t.selection()
        if not sel:
            return
        total = sum(size_of(p) for p in sel if os.path.exists(p))
        if not messagebox.askyesno("Confirmer", f"Mettre {len(sel)} élément(s) "
                                   f"({fmt(total)}) à la corbeille ?\n"
                                   "Tu pourras les restaurer depuis la corbeille."):
            return
        fails = 0
        for p in sel:
            try:
                to_trash(p)
                t.delete(p)
            except OSError:
                fails += 1
        self.total.config(text=f"Libéré : {fmt(total)}")
        if fails:
            messagebox.showwarning("Terminé", f"{fails} élément(s) n'ont pas pu être supprimés "
                                   "(utilisés par un programme ?).")

    def open_loc(self):
        key, t = self.current()
        sel = t.selection()
        if sel and key != "apps" and IS_WIN:
            subprocess.Popen(["explorer", "/select,", os.path.normpath(sel[0])])

    def uninstall(self):
        key, t = self.current()
        if key != "apps" or not t.selection():
            return messagebox.showinfo("Applications", "Va dans l'onglet Applications et choisis une app.")
        iid = t.selection()[0]
        if messagebox.askyesno("Désinstaller", f"Lancer le désinstalleur de « {t.item(iid, 'text')} » ?"):
            subprocess.Popen(self.app_cmds[iid], shell=True)


if __name__ == "__main__":
    App().mainloop()
