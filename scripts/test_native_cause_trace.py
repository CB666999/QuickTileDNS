import unittest
from native_cause_trace import classify

class NativeCauseTraceTest(unittest.TestCase):
    def line(self, tag, body):
        return classify(f"12-22 15:37:14.342  1234  5678 I {tag}: {body}")
    def test_explicit_network_id_and_no_raw_payload(self):
        value = self.line("ConnectivityService", "Switching to new default network for secret.example using NetworkAgentInfo{network{104} ip=192.0.2.1 uid=12345}")
        self.assertIn("event=default-network", value)
        self.assertIn("net=104", value)
        self.assertNotIn("secret", value)
        self.assertNotIn("192.0.2.1", value)
        self.assertNotIn("12345", value)
    def test_monitor_tag(self):
        self.assertIn("net=100", self.line("NetworkMonitor/100", "PROBE_PRIVDNS failed secret.example"))
    def test_app_allowlist(self):
        self.assertIn("net=104", self.line("QtCause", "scope=physical event=available net=104"))
        self.assertIsNone(self.line("QtCause", "scope=physical event=available net=104 secret.example"))
        self.assertIsNone(self.line("Other", "networkDestroy netId=104"))
    def test_radio_recovery(self):
        value = self.line("DSRM-0", "doRecovery(): cleanup all connections")
        self.assertIn("system=radio-recovery", value)
        self.assertIn("stall-cleanup", value)
        self.assertNotIn("stall-detected", self.line("NetworkMonitor/100", "isDataStall: result=0"))
        self.assertIn("stall-detected", self.line("NetworkMonitor/100", "isDataStall: result=1"))
    def test_refresh(self):
        self.assertIn("refresh-strict", self.line("QtHandover", "nativeRecovery=refresh-strict elapsedMs=10503"))

if __name__ == "__main__":
    unittest.main()
