#!/usr/bin/env python3
"""تشغيل سريع مع تثبيت تلقائي"""
import subprocess, sys, os

def pip(*pkgs):
    extra = ["--break-system-packages"] if "termux" in sys.executable.lower() else []
    subprocess.check_call([sys.executable,"-m","pip","install","-q",*pkgs,*extra])

try:
    import flask, pysnmp
except ImportError:
    print("📦 تثبيت المتطلبات (flask + pysnmp)...")
    pip("flask", "pysnmp")

os.chdir(os.path.dirname(os.path.abspath(__file__)))
import app as _app_module
