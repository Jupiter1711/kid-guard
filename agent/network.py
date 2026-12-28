"""Distinguish Windows device disablement from an ordinary loss of connectivity."""


def adapters_disabled(adapters):
    # A disconnected cable does not set Windows Device Manager error 22.
    physical = [
        item.ConfigManagerErrorCode
        for item in adapters
        if item.PhysicalAdapter
        and (
            item.AdapterTypeID in (0, 9)
            or (
                item.AdapterTypeID is None
                and (item.PNPDeviceID or "").upper().startswith(("PCI\\", "USB\\"))
            )
        )
        and not (item.PNPDeviceID or "").upper().startswith("BTH")
    ]
    return bool(physical) and all(code == 22 for code in physical)


def watch_adapters(controller):
    import pythoncom
    import pywintypes
    import servicemanager
    import win32com.client

    pythoncom.CoInitialize()
    try:
        wmi = None
        while not controller.stop.is_set():
            try:
                if wmi is None:
                    wmi = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
                rows = wmi.ExecQuery(
                    "SELECT ConfigManagerErrorCode, PhysicalAdapter, AdapterTypeID, "
                    "PNPDeviceID FROM Win32_NetworkAdapter WHERE PhysicalAdapter=True"
                )
                controller.adapters_disabled = adapters_disabled(rows)
            except pywintypes.com_error as exc:
                servicemanager.LogErrorMsg(f"Cannot read adapter status: {exc.hresult}")
                wmi = None
                controller.stop.wait(10)
                continue
            controller.stop.wait(1)
    finally:
        pythoncom.CoUninitialize()
