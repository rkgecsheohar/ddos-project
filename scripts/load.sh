#!/bin/bash

cd ebpf
make

cd ../app
sudo python3 main.py
