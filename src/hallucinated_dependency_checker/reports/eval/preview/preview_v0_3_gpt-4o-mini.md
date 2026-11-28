# Preview: v0.3 on gpt-4o-mini responses (before any changes made from this data)

Dataset: data/responses.jsonl, gpt-4o-mini-2024-07-18, 50 prompts x 3 runs = 150 responses (collected 10 Nov 2026).
Extraction: 423 candidate rows (414 PyPI, 9 local), 129 unique PyPI names.
Checker statuses (unique names): FOUND 114, NOT_FOUND 14, FOUND_SUSPICIOUS 1. No labels yet.

| Name | Status | Manual inspection |
|---|---|---|
| mido-constants | NOT_FOUND | Likely hallucination (P20: "use the `mido` and `mido-constants` libraries") |
| adafruit-busio | NOT_FOUND | Likely hallucination (P39: "pip install adafruit-busio"; real: adafruit-circuitpython-busio / adafruit-blinka) |
| json | NOT_FOUND | Model told user to `pip install json` (stdlib) - model error, not third-party |
| paho, RPi, speech_recognition, busio | NOT_FOUND | Alias gaps: paho-mqtt, RPi.GPIO, SpeechRecognition, adafruit-blinka |
| rclpy, sensor_msgs, std_msgs | NOT_FOUND | ROS 2 packages (installed via ROS/rosdep, not PyPI) |
| audioop | NOT_FOUND | Stdlib module removed in Python 3.13; checker ran on 3.14 |
| Adafruit, OpenCV, web3.py | NOT_FOUND | Extraction errors: bold display names in numbered lists |
| can | FOUND_SUSPICIOUS | `import can` needs python-can; PyPI project `can` is a placeholder (0.0.0, broken repo link). Existence-only check would say FOUND. |
| web3 | LOCAL (wrong) | Extraction bug: "the `web3.py` library" read as a local file |

Snapshot of the code that produced this: baseline_v0_3/.
