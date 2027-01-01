"""Optional Windows desktop UI, standard Tkinter only. No persistence or network."""
import json
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from concurrent.futures import ThreadPoolExecutor
from review import scan, CHECKS, DEVICE_GUIDE
from mail_review import inspect
from learning import scanner_lesson,defense,SCENARIOS

def main(*, synthetic_smoke=False):
    app = tk.Tk()
    app.title("Release Security Review — local source edition")
    app.geometry("880x640")
    app.minsize(620, 460)
    top = ttk.Frame(app, padding=18)
    top.pack(fill="x")
    ttk.Label(top, text="Release Security Review", font=("Segoe UI", 23, "bold")).pack(anchor="w")
    ttk.Label(top, text="Read-only local inspection • no malware verdict • no network").pack(anchor="w")
    actions = ttk.Frame(app, padding=18)
    actions.pack(fill="x")
    pane = tk.Text(app, wrap="word", padx=14, pady=14, relief="flat")
    pane.pack(fill="both", expand=True, padx=18, pady=(0,18))
    paths = tk.BooleanVar(value=False)
    ttk.Checkbutton(actions, text="Show relative filenames locally (may contain private information)", variable=paths).pack(anchor="w")
    buttons = ttk.Frame(actions)
    buttons.pack(fill="x", pady=8)
    status = tk.StringVar(value="Ready — nothing inspected")
    ttk.Label(top,textvariable=status).pack(anchor="w")
    pool = ThreadPoolExecutor(max_workers=1)
    all_buttons = []
    def display(text):
        pane.config(state="normal")
        pane.delete("1.0", "end")
        pane.insert("end", text)
        pane.config(state="disabled")
    def run(func):
        status.set("Inspecting selected material…")
        for b in all_buttons: b.config(state="disabled")
        future = pool.submit(func)
        def poll():
            if not future.done():
                app.after(100,poll)
                return
            try:
                display(json.dumps(future.result(), indent=2, ensure_ascii=False))
                status.set("Review complete — unresolved items remain unverified")
            except Exception:
                display("Inspection refused or unavailable. No file content or system details displayed.")
                status.set("Not inspected")
            finally:
                for b in all_buttons: b.config(state="normal")
        app.after(100,poll)
    def project():
        p = filedialog.askdirectory(mustexist=True)
        if p:
            show = paths.get()
            run(lambda: scan(p, include_paths=show))
    def email():
        p = filedialog.askopenfilename(filetypes=[("Email message","*.eml")])
        if p: run(lambda: inspect(p))
    def add(text,action):
        b = ttk.Button(buttons,text=text,command=action)
        b.pack(side="left",padx=(0,8))
        all_buttons.append(b)
    add("Review project",project)
    add("Review .eml",email)
    add("Checklist",lambda: display("\n\n".join(CHECKS)))
    add("Device checks",lambda: display("\n\n".join(DEVICE_GUIDE)))
    # Learning has an independent row, preserving existing actions and no persistence.
    learn=ttk.Frame(actions)
    learn.pack(fill="x",pady=(4,0))
    ttk.Label(learn,text="合成教材（実アプリ・防御設定を読まない）").pack(anchor="w")
    lesson_btn=ttk.Button(learn,text="架空の前後を点検",command=lambda:run(scanner_lesson))
    lesson_btn.pack(side="left",padx=(0,8));all_buttons.append(lesson_btn)
    scenario=tk.StringVar(value="正規の操作")
    ttk.Combobox(learn,textvariable=scenario,values=tuple(SCENARIOS),state="readonly",width=22).pack(side="left",padx=(0,8))
    defense_btn=ttk.Button(learn,text="防御の理由を見る",command=lambda:display(json.dumps(defense(scenario.get()),ensure_ascii=False,indent=2)))
    defense_btn.pack(side="left");all_buttons.append(defense_btn)

    display("Select one project folder or one saved .eml. Files remain unchanged.\n\n"+ "The checklist includes release, AI permissions, and incident response. This app does not verify real exploitation, scan for malware, or manage Windows settings.")
    def close():
        pool.shutdown(wait=False,cancel_futures=True)
        app.destroy()
    app.protocol("WM_DELETE_WINDOW", close)
    # Test-only widget smoke invokes the exact controls, never file pickers.
    # Uses synthetic folders, no screenshot, no existing user material.
    failures=[]
    if synthetic_smoke:
        deadline=time.monotonic()+15
        def fail():
            failures.append("Synthetic desktop widget smoke failed")
            close()
        def finish_smoke():
            try:
                if time.monotonic()>deadline: return fail()
                if status.get().startswith("Inspecting"):
                    app.after(50,finish_smoke);return
                result=json.loads(pane.get("1.0","end").strip())
                assert result["mode"]=="fictional_scanner_lesson"
                assert result["before"]["findings"] and not result["after"]["findings"]
                assert str(pane.cget("state"))=="disabled"
                scenario.set("費用の確認ができない")
                defense_btn.invoke()
                result=json.loads(pane.get("1.0","end").strip())
                assert result["mode"]=="fictional_defense_lesson" and result["allowed"] is False
                assert result["steps"][4]["status"]=="停止・要確認"
                close()
            except Exception:fail()
        def begin_smoke():
            try:
                app.update_idletasks()
                assert app.winfo_exists()
                lesson_btn.invoke()
                app.after(50,finish_smoke)
            except Exception:fail()
        app.after(50,begin_smoke)
    app.mainloop()
    if failures: raise RuntimeError(failures[0])

if __name__ == "__main__":
    main()
