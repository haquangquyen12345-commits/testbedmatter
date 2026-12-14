import argparse, binascii, collections, csv, statistics, struct, time
HEADER=struct.Struct('<2sHBBbBHIIQQI')
SYNC=b'\xa5\x5a'
EVENTS=('RX','TX_REQUEST','TX_OK','TX_FAIL','RX_ACK','STATS','TX_REJECT')
class Parser:
    def __init__(self): self.buf=bytearray(); self.bad=0
    def feed(self,data):
        self.buf.extend(data); b=self.buf
        while True:
            i=b.find(SYNC)
            if i<0:
                if b[-1:]==SYNC[:1]: del b[:-1]
                else: b.clear()
                return
            del b[:i]
            if len(b)<HEADER.size: return
            fields=HEADER.unpack_from(b); _,n,event,ch,*_=fields
            if event>=len(EVENTS) or not (n==0 if event==5 else 1<=n<=125) or (ch and not 11<=ch<=26):
                del b[0]; self.bad+=1; continue
            end=HEADER.size+n
            if len(b)<end+2: return
            if binascii.crc_hqx(b[:end],0xffff)!=struct.unpack_from('<H',b,end)[0]:
                del b[0]; self.bad+=1; continue
            frame=bytes(b[HEADER.size:end]); del b[:end+2]
            yield fields[2:],frame

# PCAPNG blocks, little endian. TAP metadata uses padded TLVs.
def pad(data):
    return data + bytes((-len(data)) % 4)

def option(code, data):
    return struct.pack('<HH', code, len(data)) + pad(data)

def block(kind, body):
    size = len(body) + 12
    return struct.pack('<II', kind, size) + body + struct.pack('<I', size)

def tap(frame, event, ch, rssi, lqi):
    tlvs = option(0, b'\x00')  # FCS absent
    if 11 <= ch <= 26:
        tlvs += option(3, struct.pack('<HB', ch, 0))
    if event in (0, 4) and rssi != 127:
        tlvs += option(1, struct.pack('<f', rssi))
        tlvs += option(10, bytes([lqi]))
    return struct.pack('<BBH', 0, 0, 4 + len(tlvs)) + tlvs + frame

class Pcapng:
    def __init__(self, pc, device):
        self.pc = pc
        pc.write(block(0x0a0d0d0a, struct.pack('<IHHq', 0x1a2b3c4d, 1, 0, -1) + option(4, b'Testbed Matter Thread Capture') + option(0,b'')))
        pc.write(block(1, struct.pack('<HHI', 283, 0, 65535) + option(2, device.encode()) + option(9, b'\x06') + option(0,b'')))
    def packet(self, timestamp, fields, frame):
        event,ch,rssi,lqi,err,seq,drop,ts,radio,dur=fields
        data=tap(frame,event,ch,rssi,lqi)
        direction=1 if event in (0,4) else 2
        note=(f'event={EVENTS[event]}; capture_us={dur}; capture_seq={seq}; '
              f'queue_dropped={drop}; esp_us={ts}; radio_us={radio if radio else "unavailable"}; '
              f'error={err}; MAC_bytes_no_FCS={len(frame)}; source=driver hook; '
              'TX buffer may differ from on-air bytes')
        opts=option(1,note.encode())+option(2,struct.pack('<I',direction))+option(0,b'')
        self.pc.write(block(6,struct.pack('<IIIII',0,timestamp>>32,timestamp&0xffffffff,len(data),len(data))+pad(data)+opts))

def main():
    import serial
    p=argparse.ArgumentParser(); p.add_argument('port'); p.add_argument('--prefix',default='thread'); p.add_argument('--baud',type=int,default=921600); p.add_argument('--requests',action='store_true',help='PCAP uses TX_REQUEST instead of TX_OK'); a=p.parse_args()
    parser=Parser(); groups=collections.defaultdict(list); counts=collections.Counter(); prev=None; gaps=0; offset=None; index=0; last_drop=None; initial_drop=None; last_print=0; last_ts=None
    ser=serial.Serial(); ser.port=a.port; ser.baudrate=a.baud; ser.timeout=.1; ser.dtr=False; ser.rts=False; ser.open()
    with ser, open(a.prefix+'.pcapng','wb') as pc, open(a.prefix+'_raw.csv','w',newline='') as raw:
        writer=Pcapng(pc, 'ESP32-C6 DUT '+a.port); w=csv.writer(raw)
        w.writerow(['event','channel','rssi','lqi','error','seq','queue_dropped_total','esp_us','radio_us','capture_us','mac_bytes','pcap_index'])
        try:
            while True:
                for fields,frame in parser.feed(ser.read(max(1,ser.in_waiting))):
                    event,ch,rssi,lqi,err,seq,drop,ts,radio,dur=fields
                    if last_ts is not None and ts < last_ts:
                        print("ESP reset detected; starting new timestamp epoch")
                        prev=None; offset=None
                    last_ts=ts
                    if initial_drop is None: initial_drop=drop
                    last_drop=drop
                    if event!=5:
                        if prev is not None:
                            delta=(seq-prev)&0xffffffff
                            if not 0<delta<0x80000000: raise RuntimeError('Sequence reset/out of order; start a new capture')
                            gaps+=delta-1
                        prev=seq; counts[EVENTS[event]]+=1; groups[(EVENTS[event],len(frame))].append(dur)
                    if offset is None: offset=time.time_ns()//1000-ts
                    idx=''
                    if event in (0,4,1 if a.requests else 2):
                        writer.packet(offset+ts,fields,frame); index+=1; idx=index
                    w.writerow([EVENTS[event],ch or '',rssi if rssi!=127 else '',lqi if event in (0,4) else '',err,seq,drop,ts,radio or '',dur if event!=5 else '',len(frame),idx])
                    if time.monotonic()-last_print>=1:
                        print(dict(counts),'drop total:',drop,'seq gaps:',gaps,'bad records:',parser.bad); last_print=time.monotonic(); raw.flush(); pc.flush()
        except KeyboardInterrupt: pass
        finally:
            with open(a.prefix+'_summary.csv','w',newline='') as f:
                sw=csv.writer(f); sw.writerow(['event','mac_bytes','count','min_us','max_us','mean_us','stdev_us','p95_us','p99_us'])
                for (e,n),v in sorted(groups.items()):
                    s=sorted(v); sw.writerow([e,n,len(v),min(v),max(v),statistics.mean(v),statistics.stdev(v) if len(v)>1 else '',s[(95*len(s)+99)//100-1],s[(99*len(s)+99)//100-1]])
            print(dict(counts),'drop first/last:',initial_drop,last_drop,'sequence gaps:',gaps,'bad records:',parser.bad)
if __name__=='__main__': main()
