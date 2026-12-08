#!/usr/bin/env python3
"""
Neva Module Manager
Discovers and executes patch & customization modules in order.
"""

import importlib.util
from pathlib import Path
from engine.logger import Logger


class ModuleManager:
    def __init__(self, modules_dir, context):
        self.modules_dir = Path(modules_dir)
        self.context = context
        self.modules = []
        self.discover_modules()

    def discover_modules(self):
        if not self.modules_dir.exists():
            return

        discovered = []
        for d in self.modules_dir.iterdir():
            if not d.is_dir():
                continue
            prop_file = d / "module.prop"
            apply_file = d / "apply.py"
            if prop_file.exists() and apply_file.exists():
                meta = self.parse_prop(prop_file)
                discovered.append({
                    "id": meta.get("id", d.name),
                    "name": meta.get("name", d.name),
                    "order": int(meta.get("order", 100)),
                    "path": d,
                    "apply_file": apply_file
                })

        # Sort by order ascending
        self.modules = sorted(discovered, key=lambda m: m["order"])

    def parse_prop(self, prop_file):
        data = {}
        try:
            with open(prop_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        data[k.strip()] = v.strip()
        except Exception:
            pass
        return data

    def run_all(self):
        Logger.header("STAGE: EXECUTING NEVA MODULAR PATCH ENGINE")
        Logger.info(f"Discovered {len(self.modules)} active patch modules:")
        for m in self.modules:
            Logger.info(f"  [{m['order']:02d}] {m['id']} - {m['name']}")

        success_count = 0
        for m in self.modules:
            Logger.info(f"\n---> Processing Module: {m['name']} ({m['id']})")
            spec = importlib.util.spec_from_file_location(f"mod_{m['id']}", m["apply_file"])
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if hasattr(mod, "apply"):
                try:
                    res = mod.apply(self.context)
                    if res is not False:
                        success_count += 1
                except Exception as e:
                    Logger.warn(f"Module {m['id']} encountered an error: {e}")
            else:
                Logger.warn(f"Module {m['id']} has no apply() function")

        Logger.success(f"\nAll modules processed: {success_count}/{len(self.modules)} succeeded.")
        return success_count
