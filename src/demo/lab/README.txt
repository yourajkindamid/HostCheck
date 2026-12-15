Put your REAL files from the FVP here so `python demo/quick_demo.py l1` uses them instead of generated tokens:

  token.txt        first token (the one golden.json was made from)
  token2.txt       second token from the same Realm session
  token_m500.txt   token from the Realm launched with a different -m
  token3.txt       token made for the challenge in nonce.hex
  nonce.hex        the 128-hex-character challenge used for token3.txt
  golden.json      saved by `python -m hostcheck token-save token.txt golden.json`

If any file is missing the demo falls back to generated tokens and says so.
