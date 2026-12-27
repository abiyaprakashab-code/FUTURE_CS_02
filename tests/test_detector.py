import unittest
from detector import analyze

class DetectorTests(unittest.TestCase):
    def test_phishing_indicators(self):
        r = analyze("URGENT account suspended verify now password OTP http://bit.ly/x", "help@example.net")
        self.assertEqual(r["classification"], "Phishing")
    def test_neutral_text(self):
        r = analyze("Hello, here is the public meeting agenda.", "team@example.org")
        self.assertEqual(r["classification"], "Safe")

if __name__ == "__main__":
    unittest.main()
