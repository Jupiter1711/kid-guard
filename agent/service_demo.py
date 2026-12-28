import servicemanager
import win32event
import win32service
import win32serviceutil


class DemoService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OGKDemo"
    _svc_display_name_ = "OpenGuard Kids Demo"

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("OGKDemo: Started")
        win32event.WaitForSingleObject(self.stop_event, win32event.INFINITE)
        servicemanager.LogInfoMsg("OGKDemo: Stopped")

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_event)


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(DemoService)
