"""Punkt startowy StraznikPoczty.exe."""

import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from desktop.__main__ import main
    main()
