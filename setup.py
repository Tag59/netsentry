from setuptools import setup, find_packages

setup(
    name="netsentry",
    version="1.0.0",
    description="Outil de scanner de sécurité réseau en Python",
    author="Ethan Joets",
    author_email="ethanj010304@gmail.com",
    license="MIT",
    packages=find_packages(),
    python_requires=">=3.12",
    install_requires=[
        "scapy>=2.5.0",
        "rich>=13.0.0",
        "jinja2>=3.1.0",
    ],
    entry_points={
        "console_scripts": [
            "netsentry=netsentry.__main__:main",
        ],
    },
)
