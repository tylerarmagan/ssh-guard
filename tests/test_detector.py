import unittest
from unittest.mock import patch
import detector

class DetectorTests(unittest.TestCase):
    def setUp(self):
        detector.failures.clear()
        detector.alerted_ips.clear()

    def test_threshold(self):
        line = "Failed password for sshlab from 192.168.56.103 port 12345 ssh2"
        with patch.object(detector,"add_event") as event, patch.object(detector,"AUTO_BLOCK",False), patch.object(detector,"log_event"):
            for _ in range(4):
                detector.process_line(line)
            self.assertFalse(any(c.args[0]=="ALERT" for c in event.call_args_list))
            detector.process_line(line)
            self.assertEqual(sum(c.args[0]=="ALERT" for c in event.call_args_list),1)

    def test_window_expiry(self):
        line = "Failed password for sshlab from 192.168.56.103 port 12345 ssh2"
        with patch.object(detector,"add_event") as event, patch.object(detector,"AUTO_BLOCK",False), patch.object(detector,"log_event"), patch.object(detector.time,"monotonic",side_effect=[0,20,40,60,80]):
            for _ in range(5):
                detector.process_line(line)
            self.assertFalse(any(c.args[0]=="ALERT" for c in event.call_args_list))

if __name__=="__main__":
    unittest.main()
