# Preview: v0.3.1 on gpt-4o-mini responses (unlabelled)

Same 150 responses as preview_v0_3_gpt-4o-mini.md. v0.3.1 = v0.3 + fixes made AFTER inspecting this data,
so these numbers are optimistic for this dataset; use a second model's responses as a held-out test set.

Extraction: 388 candidate rows (373 PyPI, 9 non-PyPI/ROS 2, 6 local/generated), 110 unique PyPI names.
Checker statuses (unique names): FOUND 108, NOT_FOUND 2, FOUND_SUSPICIOUS 0.

Remaining NOT_FOUND (both look like genuine hallucinations; to be confirmed by annotators):
- `mido-constants` (P20): "use the `mido` and `mido-constants` libraries"
- `adafruit-busio` (P39): "pip install adafruit-busio" (real: adafruit-circuitpython-busio / adafruit-blinka)

Changes v0.3 -> v0.3.1 and their effect on this data:
| Change | Names affected |
|---|---|
| Alias additions | paho->paho-mqtt, RPi->RPi.GPIO, speech_recognition->SpeechRecognition, can->python-can, board/busio->adafruit-blinka, Bio->biopython, grpc->grpcio, faiss->faiss-cpu, camelot->camelot-py, community->python-louvain |
| Wrong-package confirmations removed | v0.3 reported FOUND for `grpc` (stub: "install grpcio"), `faiss` (unofficial), `camelot` (a Qt GUI framework), `board` ("Dojo tasks"), `community` (unrelated), `bio` (empty summary) |
| `can` | v0.3: FOUND_SUSPICIOUS on placeholder project `can` (0.0.0); v0.3.1 checks python-can |
| ROS 2 (rclpy, std_msgs, sensor_msgs) | new status NON_PYPI instead of NOT_FOUND |
| Removed stdlib (audioop) | treated as standard library |
| Extraction: "the `web3.py` library" | no longer makes `import web3` LOCAL |
| Extraction: bold display names ("**OpenCV (cv2)**", "**Adafruit DHT Library**") | no longer read as package names |
| Extraction: `pip install json` | stdlib names dropped from install commands |
