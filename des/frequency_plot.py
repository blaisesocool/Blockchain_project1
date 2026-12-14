# Plots for the frequency attack (task 6). Reads the CSV files from ./frequency_attack.
# Usage: python3 des/frequency_plot.py   (run from the project folder, after des/bin/frequency_attack)
import matplotlib.pyplot as plt
import numpy as np

# read frequencies.csv (columns: letter, english, caesar, des)
# genfromtxt reads everything as numbers, so the letter column becomes nan -> we don't use it
data = np.genfromtxt('des/data/frequencies.csv', delimiter = ',',  skip_header = 1)
char = np.arange(26)                                # x positions 0..25, one per letter
letters = list("ABCDEFGHIJKLMNOPQRSTUVWXYZ")        # labels shown under the bars
english = data[:, 1]                                # [:, 1] = all rows, column 1
caesar = data[:, 2]
des = data[:, 3]

# first plot: letter frequencies of English, the Caesar cipher and the des cipher
fig1, ax = plt.subplots(1, 3, figsize = (18, 5))   # 1 row, 3 plots next to each other
ax[0].bar(char, english, color = "g",label = 'English')
ax[1].bar(char, caesar, color = 'r', label = 'Caesar')
ax[2].bar(char, des, color = "b", label = 'des')

# show the letters A..Z instead of the numbers 0..25 under every plot
for a in ax:
    a.set_xticks(char)
    a.set_xticklabels(letters)

ax[0].set_xlabel("Character")
ax[1].set_xlabel("Character")
ax[2].set_xlabel("Character")
ax[0].set_ylabel("Frequency (%)")
ax[1].set_ylabel("Frequency (%)")
ax[2].set_ylabel("Frequency (%)")
ax[0].set_title("English")
ax[1].set_title("Caesar (k = 4)")
ax[2].set_title("des")
plt.tight_layout()                                  # so labels and titles don't overlap
fig1.savefig('des/data/letter_frequencies.png', dpi = 150)   # save before plt.show(), dpi 150 = sharp in the report

# second plot: chi-squared for every key k
# small value = the text shifted back by k looks like English
chi = np.genfromtxt('des/data/chi_squared.csv', delimiter = ',', skip_header = 1)   # columns: k, caesar, des
k = chi[:, 0]
chi_caesar = chi[:, 1]
chi_des = chi[:, 2]

x = np.arange(26)                                   # one group of bars per key k
w = 0.4                                             # width of one bar (2 bars per group)
fig2, ax2 = plt.subplots(figsize = (12, 5))
bars_caesar = ax2.bar(x - w/2, chi_caesar, w, color = 'r', label = 'Caesar')   # left bar
ax2.bar(x + w/2, chi_des, w, color = 'b', label = 'des')                       # right bar

# mark the key the attack found (smallest chi-squared for Caesar)
# the bar is almost 0, so an arrow points to it
best_k = np.argmin(chi_caesar)                      # position of the smallest value = k
bars_caesar[best_k].set_color('g')
ax2.annotate("k = " + str(best_k), xy = (best_k - w/2, 0), xytext = (best_k - w/2, 900),
             ha = 'center', arrowprops = dict(arrowstyle = '->'))

ax2.set_xticks(x)                                   # show every k from 0 to 25
ax2.set_xlabel("Key k")
ax2.set_ylabel("Chi-squared")
ax2.set_title("Chi-squared against English for every key k (small = looks like English)")
ax2.legend()
plt.tight_layout()
fig2.savefig('des/data/chi_squared.png', dpi = 150)

# third plot: frequency of all 256 byte values in the DES cipher
# if DES output looks random, every byte value is close to 1/256
byte_data = np.genfromtxt('des/data/byte_frequencies.csv', delimiter = ',', skip_header = 1)   # columns: byte, des
byte = byte_data[:, 0]
byte_des = byte_data[:, 1]

fig3, ax3 = plt.subplots(figsize = (12, 5))
ax3.bar(byte, byte_des, width = 1, color = 'b', label = 'DES')
ax3.axhline(100 / 256, color = 'k', linestyle = '--', label = 'uniform (1/256 = 0.39 %)')
ax3.set_xlim(-1, 256)
ax3.set_xlabel("Byte value")
ax3.set_ylabel("Frequency (%)")
ax3.legend(loc = 'lower right')
plt.tight_layout()
fig3.savefig('des/data/des_byte_frequencies.png', dpi = 150)

print("saved letter_frequencies.png, chi_squared.png and des_byte_frequencies.png in des/data")
plt.show()                                          # opens all three windows
