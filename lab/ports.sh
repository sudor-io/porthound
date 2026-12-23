#!/bin/bash
# Prints the lab's open ports in the format PortHound reads.
for c in weak strict dc; do
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ph-$c)
  docker exec ph-$c ss -lntuH | awk -v ip=$ip '{n=split($5,a,":"); p=a[n]; if ($5 !~ /^127\.|^\[::1\]|%lo/ && p<30000) print ip":"p"/"$1}' | sort -u
done
for c in mock-weak mock-strict; do
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ph-$c)
  echo "$ip:23,1433,1521,2375,5900,5985,6000,9200,20048,27017,4444,4445,4446"; echo "$ip:623/udp"
done
