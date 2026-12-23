#!/bin/bash
# Removes the lab.
docker rm -f ph-weak ph-strict ph-dc ph-mock-weak ph-mock-strict ph-old-debian ph-old-rockylinux ph-old-alpine; docker network rm porthound-lab
