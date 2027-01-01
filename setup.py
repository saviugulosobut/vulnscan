from setuptools import setup, find_packages

setup(
    name="vulnscan",
    version="0.1.0",
    description="Scanner de vulnerabilidades para testar seus próprios apps web e Android",
    packages=find_packages(),
    install_requires=["requests>=2.31.0", "androguard>=3.4.0"],
    entry_points={"console_scripts": ["vulnscan=vulnscan.cli:main"]},
    python_requires=">=3.9",
)
