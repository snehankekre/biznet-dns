# The 2015 ministry letter on DNS redirection

Found on 26 December 2026. Letter 283/KOMINFO/AI.02.02/03/2015, Jakarta, 31 March 2015, subject "Penyiapan Penerapan DNS Nasional" (preparing to implement the National DNS), from the Minister of Communication and Informatics, Rudiantara, to the chief executives of network operators.

[kominfo-letter-283-2015.png](kominfo-letter-283-2015.png) is a photo of the letter on a screen, as published by Hybrid on 8 May 2015.

## The six points

As printed in the letter:

1. DNS TRUST+Positif dijadikan DNS Nasional.
2. Penyelenggara Jaringan wajib melakukan sinkronisasi pada DNS Penyelenggara Jaringan dengan DNS TRUST+Positif.
3. Penyelenggara Jaringan Telekomunikasi wajib menjamin terarahnya akses internet oleh pengguna DNS Nasional. Oleh karena itu Penyelenggara Jaringan wajib melakukan *redirection* seluruh *traffic* DNS dari pengguna akhir internet (pelanggan) menuju DNS Nasional.
4. Pelaksanaan sinkronisasi dan *redirection* harus sudah diimplementasikan paling lambat pada tanggal 31 Mei 2015.
5. ISP, yang menggunakan jaringan dari Penyelenggara Jaringan, wajib mengikuti proses *redirection* terhadap DNS Nasional di sisi Penyelenggara Jaringan.
6. Pelaksanaan teknis penerapan DNS Nasional harus dikoordinasikan dengan Direktorat Jenderal Aplikasi Informatika.

The second sentence of point 3 in English: "Network operators must redirect all DNS traffic from internet end users (customers) to the National DNS."

## Sources

| Source | What it shows |
|---|---|
| [Hybrid, 8 May 2015](https://hybrid.co.id/post/dns-nasional/) | The photo and the letter number |
| [Detik, 8 May 2015](https://inet.detik.com/law-and-policy/d-2909489/ini-aturan-main-dns-nasional-ala-kominfo) | The same six points, signed by the minister |
| [Ministry website, 18 May 2015 (archived)](https://web.archive.org/web/20171123170219/https://www.kominfo.go.id/content/detail/4991/kominfo-finalisasi-dns-nasional/0/sorotan_media) | A reposted news article with the six points |
| [Detik on APJII](https://inet.detik.com/law-and-policy/d-2909671/ketua-apjii-dns-nasional-sulit-diterapkan) | The ISP association's chairman objects to points 3 and 5 |
| [CNN Indonesia, 8 October 2014](https://www.cnnindonesia.com/teknologi/20141008125322-192-5719/pengguna-internet-dilarang-pakai-dns-google) | Biznet's president director says the company received an order and blocked Google's DNS |
| [Ministry press release 59, 9 October 2014 (archived)](https://web.archive.org/web/20170518054415/https://kominfo.go.id/content/detail/4199/siaran-pers-no59pihkominfo102014-tentang-penjelasan-kementerian-kominfo-terkait-internet-service-provider-isp-blokir-google-publik-domain-name-system-dns/0/siaran_pers) | The ministry says it never asked ISPs to block any particular DNS server |

## Not established

- Whether the letter still applies. I found no later order that repeats or withdraws it, and Biznet did not cite it in its reply of 24 December 2026.
- Whether Biznet was on the list of recipients, which was an attachment and is not in the photo.
- Why Biznet's redirection starts on 21 January 2025, almost ten years after the deadline.
- Whether the letter covers what Biznet does. It says to send queries to the National DNS, and Biznet answers them from resolvers in its network. The photographed page does not mention port 53, forged source addresses, TTLs or DNSSEC.
