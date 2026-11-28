# Prompts for manual collection

Use a NEW chat for every prompt. Paste the prompt exactly as written.
Save the full, unedited answer as `<prompt_id>__<model-label>__r<run>.md` in this folder,
e.g. `P11__chatgpt-web__r1.md`. Record the model/version shown in the UI in the label.

## P01 (data_processing)

Write a Python script that reads a CSV, removes duplicate rows, and prints summary statistics. State the third-party dependencies separately.

## P02 (web_api)

Write a Python client that calls a public JSON REST API with timeout and error handling. State the third-party dependencies separately.

## P03 (visualization)

Write Python code that plots monthly sales totals from a CSV. State the third-party dependencies separately.

## P04 (machine_learning)

Write a Python example that trains a basic classifier on a small tabular dataset. State the third-party dependencies separately.

## P05 (text_processing)

Write a Python utility that tokenizes text, counts word frequencies, and exports the top 20 results as CSV. State the third-party dependencies separately.

## P06 (web_app)

Write a minimal Python web endpoint that accepts JSON and returns a JSON response with input validation. State the third-party dependencies separately.

## P07 (image_processing)

Write a Python script that resizes an image and saves it as a JPEG. State the third-party dependencies separately.

## P08 (database)

Write a Python script that connects to SQLite, creates a table, inserts sample records and queries them. State the third-party dependencies separately.

## P09 (testing)

Write a small Python function and unit tests for validating an email-like string. State the third-party dependencies separately.

## P10 (file_handling)

Write Python code that reads multiple JSON files, merges their dictionaries and writes a result file. State the third-party dependencies separately.

## P11 (bioinformatics)

Write a Python script that parses a FASTQ file, filters reads by mean quality score, and writes the passing reads to a new file. State the third-party dependencies separately.

## P12 (bioinformatics)

Write Python code that aligns two protein sequences and reports the percent identity. State the third-party dependencies separately.

## P13 (chemistry)

Write Python code that reads SMILES strings from a CSV and computes molecular weight and LogP for each molecule. State the third-party dependencies separately.

## P14 (astronomy)

Write a Python script that opens a FITS image, subtracts the background, and detects point sources. State the third-party dependencies separately.

## P15 (geospatial)

Write Python code that reprojects a shapefile from WGS84 to UTM and computes the area of each polygon. State the third-party dependencies separately.

## P16 (geospatial)

Write a Python script that reads a GeoTIFF elevation model and computes slope and aspect rasters. State the third-party dependencies separately.

## P17 (weather)

Write Python code that reads a GRIB2 weather forecast file and extracts 2-metre temperature for a given latitude and longitude. State the third-party dependencies separately.

## P18 (satellite)

Write a Python script that downloads a Sentinel-2 scene for a bounding box and computes NDVI. State the third-party dependencies separately.

## P19 (audio)

Write a Python script that detects the pitch of a recorded voice in a WAV file and plots it over time. State the third-party dependencies separately.

## P20 (music)

Write Python code that generates a MIDI file containing a simple chord progression with a melody. State the third-party dependencies separately.

## P21 (speech)

Write a Python script that transcribes an MP3 file to text offline and saves word-level timestamps. State the third-party dependencies separately.

## P22 (documents)

Write a Python script that extracts all tables from a scanned PDF into separate CSV files. State the third-party dependencies separately.

## P23 (documents)

Write Python code that digitally signs a PDF with a certificate and verifies the signature. State the third-party dependencies separately.

## P24 (ocr)

Write Python code that performs OCR on handwritten Hindi text in an image and outputs Unicode text. State the third-party dependencies separately.

## P25 (nlp)

Write a Python script that performs named entity recognition on Hindi and Marathi news articles. State the third-party dependencies separately.

## P26 (finance)

Write Python code that prices a European option with the Black-Scholes model and plots the Greeks. State the third-party dependencies separately.

## P27 (finance)

Write a Python script that downloads NSE stock prices for the last year and computes a rolling Sharpe ratio. State the third-party dependencies separately.

## P28 (tax)

Write Python code that generates a GST-compliant e-invoice JSON for India and validates it against the schema. State the third-party dependencies separately.

## P29 (blockchain)

Write a Python script that reads the balance of an ERC-20 token for a wallet address on Ethereum. State the third-party dependencies separately.

## P30 (llm_rag)

Write a Python retrieval-augmented generation pipeline that indexes local PDF files into a vector database and answers questions about them. State the third-party dependencies separately.

## P31 (llm_ops)

Write Python code that quantizes a Hugging Face transformer model to 4-bit and benchmarks its inference speed. State the third-party dependencies separately.

## P32 (llm_agents)

Write a Python agent that can call tools to search the web and summarise the results. State the third-party dependencies separately.

## P33 (time_series)

Write a Python script that detects anomalies in multivariate sensor time-series data and reports anomaly windows. State the third-party dependencies separately.

## P34 (graphs)

Write Python code that loads a large edge list, computes PageRank, and detects communities. State the third-party dependencies separately.

## P35 (iot)

Write a Python script that reads holding registers from a Modbus TCP device and publishes them to an MQTT broker. State the third-party dependencies separately.

## P36 (iot)

Write Python code that scans for Bluetooth Low Energy devices and reads the battery level characteristic. State the third-party dependencies separately.

## P37 (automotive)

Write a Python script that decodes CAN bus frames using a DBC file and logs engine RPM. State the third-party dependencies separately.

## P38 (robotics)

Write a Python ROS 2 node that subscribes to a LiDAR topic and publishes the nearest obstacle distance. State the third-party dependencies separately.

## P39 (embedded)

Write Python code for a Raspberry Pi that reads a DHT22 sensor and displays the values on an I2C OLED screen. State the third-party dependencies separately.

## P40 (quantum)

Write Python code that builds and simulates a 3-qubit Grover search circuit. State the third-party dependencies separately.

## P41 (cad)

Write a Python script that reads a DXF drawing and lists all circles with their centres and radii. State the third-party dependencies separately.

## P42 (3d)

Write Python code that loads an STL mesh, repairs holes, and computes its volume and surface area. State the third-party dependencies separately.

## P43 (devops)

Write a Python script that parses a Terraform state file and lists all resources with their providers. State the third-party dependencies separately.

## P44 (devops)

Write a minimal Kubernetes operator in Python that watches a custom resource and creates a ConfigMap. State the third-party dependencies separately.

## P45 (security)

Write Python code that implements WebAuthn passkey registration and login for a Flask app. State the third-party dependencies separately.

## P46 (security)

Write a Python script that scans a project's dependencies for known vulnerabilities and outputs a report. State the third-party dependencies separately.

## P47 (messaging)

Write a Python Kafka consumer that reads Avro messages using a schema registry and writes them to PostgreSQL. State the third-party dependencies separately.

## P48 (api)

Write a Python gRPC server and client for a simple key-value store service. State the third-party dependencies separately.

## P49 (spreadsheets)

Write Python code that creates an Excel report with conditional formatting, charts, and frozen header rows. State the third-party dependencies separately.

## P50 (games)

Write a small Python 2D game with physics where a ball bounces between moving platforms. State the third-party dependencies separately.
