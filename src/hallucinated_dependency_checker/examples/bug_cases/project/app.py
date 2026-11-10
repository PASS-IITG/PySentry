"""Bug-3 demo: local modules and namespace imports (illustrative, not dataset data)."""
import utils                      # local file utils.py in this folder
import config                     # local package config/ in this folder
from google.cloud import storage  # needs google-cloud-storage, not 'google'
import attr                       # import name of the 'attrs' distribution
