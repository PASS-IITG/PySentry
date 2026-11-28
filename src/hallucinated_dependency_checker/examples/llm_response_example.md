<!-- Constructed example of an LLM-style answer for demonstrating --response.
     Not a dataset observation. `pandas-easy-pivot` is a hallucinated name
     listed in the public DepScope hallucinations dataset. -->
Here's a script that loads a CSV, pivots it and plots monthly totals.

First install the dependencies:

```bash
pip install pandas matplotlib pandas-easy-pivot>=0.2 --upgrade
```

**helpers.py**

```python
def month_key(d):
    return d.strftime("%Y-%m")
```

**main.py**

```python
import os
import pandas as pd
import matplotlib.pyplot as plt
from pandas_easy_pivot import quick_pivot
from helpers import month_key
import yaml

df = pd.read_csv("sales.csv", parse_dates=["date"])
...
```

### Third-party dependencies
- `pandas` - data loading
- `matplotlib` - plotting
- `pandas-easy-pivot` (pivot helpers)
- PyYAML

### Steps
1. Load the data from the CSV
2. Pivot by month
