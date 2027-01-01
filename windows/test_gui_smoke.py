"""Windows-native Tk widget smoke: only fictional generated data."""
import sys,unittest
@unittest.skipUnless(sys.platform=='win32','requires actual Windows/Tk runtime')
class GuiSmoke(unittest.TestCase):
    def test_learning_controls(self):
        # Do not skip if Tk is missing on a Windows runner: report that failure.
        import desktop
        desktop.main(synthetic_smoke=True)
if __name__=='__main__':unittest.main()
