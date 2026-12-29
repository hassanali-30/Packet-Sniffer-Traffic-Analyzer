"""VibeSecOps-style packet analysis interface."""
import json,tkinter as tk
from tkinter import filedialog,messagebox,scrolledtext
import traffic_analyzer as engine
BG="#111827"; PANEL="#1f2937"; ACCENT="#22d3c5"; TEXT="#f8fafc"; MUTED="#9ca3af"
def main():
 root=tk.Tk(); root.title("Packet Analyzer | Security review"); root.geometry("900x620"); root.configure(bg=BG)
 tk.Label(root,text="Packet Analyzer",font=("Segoe UI",22,"bold"),fg=TEXT,bg=BG).pack(anchor="w",padx=24,pady=(22,2))
 tk.Label(root,text="Metadata-only authorized PCAP review",font=("Segoe UI",11),fg=MUTED,bg=BG).pack(anchor="w",padx=25)
 path=tk.StringVar(); bar=tk.Frame(root,bg=BG); bar.pack(fill="x",padx=24,pady=18)
 tk.Entry(bar,textvariable=path,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat").pack(side="left",fill="x",expand=True,ipady=9)
 def choose():
  value=filedialog.askopenfilename(filetypes=[("PCAP files","*.pcap *.pcapng"),("All files","*.*")])
  if value:path.set(value)
 tk.Button(bar,text="Choose PCAP",command=choose,bg=ACCENT,fg="#062b2b",relief="flat").pack(side="left",padx=(10,0),ipady=7)
 out=scrolledtext.ScrolledText(root,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat",font=("Consolas",10)); out.pack(fill="both",expand=True,padx=24,pady=(0,24))
 def run():
  try: out.delete("1.0","end"); out.insert("end",json.dumps(engine.summarize(engine.read_pcap(path.get())),indent=2))
  except Exception as exc: messagebox.showerror("Review failed",str(exc))
 tk.Button(root,text="Analyze PCAP",command=run,bg=ACCENT,fg="#062b2b",relief="flat",font=("Segoe UI",11,"bold")).pack(pady=(0,18),ipadx=14,ipady=8)
 root.mainloop()
if __name__=="__main__": main()
