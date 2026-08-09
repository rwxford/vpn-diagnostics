"""Package setup for vpndiag."""

from setuptools import find_packages, setup

setup(
    name="vpndiag",
    version="1.0.0",
    description="macOS VPN connectivity diagnostics tool",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[],
    extras_require={
        "enhanced": ["rich>=13.0"],
        "dev": ["pytest>=7.0"],
    },
    entry_points={
        "console_scripts": [
            "vpndiag=vpndiag.cli:main",
        ],
    },
)
