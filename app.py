
from __future__ import annotations

import ipaddress
import math
import re
import tempfile
import tldextract

from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
import streamlit as st
from PIL import Image, ImageOps, ImageFilter

_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None
)
