import os
import subprocess

subprocess.Popen(args='ls -la', shell=True)
subprocess.Popen(args='/bin/ls -la', shell=True)
subprocess.call(args='ls %s' % 'x', shell=True)
os.popen(cmd='ls -la')
os.popen(cmd='/bin/ls -la')
