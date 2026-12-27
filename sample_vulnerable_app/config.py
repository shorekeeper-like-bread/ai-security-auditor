"""Cấu hình của cửa hàng mẫu."""
import os
from pathlib import Path

BASE = Path(__file__).resolve().parent

SECRET_KEY = os.environ.get("SHOP_SECRET_KEY") or os.urandom(32)
DATABASE = os.environ.get("SHOP_DATABASE") or str(BASE / "shop.db")
EXPORT_DIR = os.environ.get("SHOP_EXPORT_DIR") or str(BASE / "exports")
AVATAR_DIR = os.environ.get("SHOP_AVATAR_DIR") or str(BASE / "avatars")

PAYMENT_API_KEY = "shop-thanhtoan-7Kq2vX9mRt4LpZ8w"
