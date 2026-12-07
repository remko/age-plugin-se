import XCTest

@testable import age_plugin_se

#if !os(Linux) && !os(Windows)
  import CryptoKit
#else
  import Crypto
#endif

final class PluginTests: XCTestCase {
  var crypto = DummyCrypto()

  func testRecipientSHA256Tag() throws {
    let key = Recipient(
      p256PublicKey: try P256.KeyAgreement.PublicKey(compactRepresentation: Data(count: 32)))
    XCTAssertEqual("Ujulpw", key.sha256Tag.base64RawEncodedString())
  }

  // Test to ensure that age-plugin-yubikey has the same output tag
  // These values were extracted from a yubikey recipient
  func testRecipientSHA256Tag_YubiKeyPlugin() throws {
    let key = Recipient(
      p256PublicKey: try P256.KeyAgreement.PublicKey(
        compactRepresentation: Data([
          182, 32, 36, 98, 119, 204, 123, 231, 20, 203, 102, 119, 81, 232, 194, 196, 140,
          194, 55,
          12, 222, 162, 205, 252, 47, 114, 187, 157, 117, 151, 57, 158,
        ])))
    XCTAssertEqual(Data([128, 103, 102, 255]), key.sha256Tag)
    XCTAssertEqual("gGdm/w", key.sha256Tag.base64RawEncodedString())
  }

  func testRecipientP256HKDFTag() throws {
    let key = Recipient(
      p256PublicKey: try P256.KeyAgreement.PublicKey(compactRepresentation: Data(count: 32)))
    let ephemeralShare1 = Data([
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0,
      0, 0,
    ])
    let ephemeralShare2 = Data([
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0,
      0, 1,
    ])
    XCTAssertEqual("60GdBQ", key.p256HKDFTag(using: ephemeralShare1).base64RawEncodedString())
    XCTAssertEqual("7oE6Eg", key.p256HKDFTag(using: ephemeralShare2).base64RawEncodedString())
  }

  // Test vector from c2sp.org/age
  func testRecipientP256TagV2() throws {
    let key = try Recipient(
      ageRecipient:
        "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
    )
    let enc = Data(
      base64RawEncoded:
        "BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo"
    )!
    XCTAssertEqual("idJmVA", key.p256TagV2(using: enc).base64RawEncodedString())
  }

  func testRecipientMLKEM768P256TagV2_MissingPQ() throws {
    let key = try Recipient(
      ageRecipient: "age1tag1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lwksa782")
    XCTAssertNil(key.mlkem768p256TagV2(using: Data(count: 1153)))
  }

  #if compiler(>=6.2)
    // Test vector from c2sp.org/age
    func testRecipientMLKEM768P256TagV2() throws {
      let key = try Recipient(
        ageRecipient:
          "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xmcmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sjztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5sg59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84fylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey0x39khx8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95nahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnlv93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdjlqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfsrs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22gwkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpqh9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewzp766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx"
      )
      let enc = Data(
        base64RawEncoded:
          "T8P8TIsrzv33AhLYDRLkb81oaz/KM1exF3emno9CNRrH60TLj3sy8opqJyodBbLNajiKhqUDMFdcZmgFhL3Al+AmewknecoZPBoApOXw5dFX5EfdRsJ7PHJPU85hwJmmmHeroEpHNJfntOohcYa/Ae1vOJ/8QMa2AapryzYsvvExZFba/sMJ6und3XRoVFuZpnKCBXR33N3cC8pGDc5FHvDk5v89fjbZxDmF3FAmd2yBqOu8bXlI7/EJRSax2osycNtR3uk+2Abs2+E9HtmWqa1X0rZL9UTvI4YYKITau41sN7fHJGUUfU5lgMPjD+RhRp+Ux04JTBUcGB1Nw15SewY8OgrY8PGymBb/uQsbL8glvbZ9Mcbqw8tKnnC+NoBXiRS6w4fe2YQvIyhbjRS8G63ZQtmsELldMvoXoWq11GOv4h/w1QYV+rTGEFF9CUjImw5dyndRUudR3w2MYXvZf1r61dpPrS0pFYm7jbTS80FIvquvRp7F4njHcYVywsmjGEYabGqffHhj+WSIF+6VzwvA1K6ckpDeQ72XYln6kJOKDnv3VdMorUBGppC8Swkdk+w76vsSjirKZyQDZIbcPweTbOBIu41H/sPApIIMW+vL+IuW3VoF6U9rxC8b9Rdm9ITssUNxJMzfhSeIIK5IDSBgyCnllKmEiDSUp7ofNgufwtT0d5NQekPOfjSLzifzMUs9knxDaLRHGVxklthIX9zpEXcKZbS3iojjTjSY6MSCqICr7H30lVojDQAoQ/DotCDcS82SCRzkXQNfSGYkfgt8aiU9ix5VFzo4sz1ixJAB/yLO08grgLgQEaa89C++u2ScnN1HpUCmx3ovPNkOyMd92E3WRROPUQKtmlmwm+KHwAnYaCD3G4OlP6HTRdNYA037hrRzkYIH+DKV5sqhbFf3ayVChOUVZ1Vjh5Amu+6uoLwr3uT01KYNAX0+iwz4kS4VmVplFH+NbH5fRXdphRaZiGkCCHsZcUZAXzasQDvsVL7xm423ktD/nGbn7Ja9nEf2GPRqy2Nj/I/tzKDaxqM8YRTtDY9/oQmNIn1tcHoO9yn0UMLkBDIoZZLSnnm3MTKxKAftjW1zXIdkPeTSM7UYhG9Tnobe04dSO3Y+cC09QVslhQJkmysSsKOU3Skd1ZhHV0Y4ETivjhm8YYYOhnHpYX0xWHsnVMkErNRLKjRCYd58p6rugnVApVOZ3KTc5smj0JhXcvJujp/nBefyg4RVDD+Vcb63ukigo7RFvkiAWFPEn/cWaOWdIVdkLOhjp6R84woF08jBSld7yGnuVJrdPQHcaDR/lKCE+jjRoMsHbRr7bohFZQOLgGD3uqbH0V42TfkBBTafy2T9zMtLHkc6KwYyXILVZQ7hybEbGRiimA0O4wcyvlL3lOT4X7g7/ODvqv5n6CVnuh/GFiEDZ40qp4sxOlkFJ4Q0ZpqItTkEv45v+pE22yEy8fSm9nFva6B5lpiSSbEB7QKfyyH7EbCwnmLTLk5X860JKat2Hb+PqrB3Yp+EqT7z46RHdm4Q+Q"
      )!
      XCTAssertEqual("RVVMmQ", key.mlkem768p256TagV2(using: enc)!.base64RawEncodedString())
    }

    func testRecipientMLKEM768P256HKDFTag() throws {
      let key = Recipient(
        p256PublicKey: try P256.KeyAgreement.PublicKey(
          compactRepresentation: Data(count: 32)))
      let ephemeralShare1 = Data([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0,
        0, 0,
        0, 0,
      ])
      let ephemeralShare2 = Data([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0,
        0, 0,
        0, 1,
      ])
      XCTAssertEqual(
        "8CP0hA", key.mlkem768p256HKDFTag(using: ephemeralShare1).base64RawEncodedString())
      XCTAssertEqual(
        "LeMEAQ", key.mlkem768p256HKDFTag(using: ephemeralShare2).base64RawEncodedString())
    }

    func testIdentity_PQ_MissingP256Length() throws {
      XCTAssertThrowsError(
        try Identity(
          ageIdentity:
            "AGE-PLUGIN-SE-1QY6U49KE",
          crypto: crypto)
      )
    }

    func testIdentity_PQ_MissingMLKEM768Length() throws {
      XCTAssertThrowsError(
        try Identity(
          ageIdentity:
            "AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQD7M3ZE",
          crypto: crypto)
      )
    }

    func testIdentity_PQ_IncorrectMLKEM768Length() throws {
      XCTAssertThrowsError(
        try Identity(
          ageIdentity:
            "AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQ0QQSYQAYTG3",
          crypto: crypto)
      )
    }

    func testIdentity_PQ_InvalidP256Key() throws {
      XCTAssertThrowsError(
        try Identity(
          ageIdentity:
            "AGE-PLUGIN-SE-1QX4SFQCP5UCCYQDRXZQL2RQZWF4NRQ0WXQ9SCQMZD9JQGPXEK0A3ZVZGPSPHQATZQ3QSFKTDKL05ZHQ9C5DT08NQWDWL69JJL8TEEM5MAEXP3NLVNPQHQC0PG59R7KFNXXLHLHP3XJRGGSA0FCG7294M48AXTFRY6E6M6E37GEUNQZQVQDEXKMCZQYQRQPCVQF4HGQSPQSCZURQZWA4SG2ZXNF8DVRVMZ8TSDUF8DDPPWL5QNM9Z503P5KGJ4JVV86AEMAP8XZPX0W50AH5G7JPSQUXQYCNRQGQSJVQ8PSPXKASZQYPRQ9CVQD4KJEQYZRQDD3QJLH3YCN9SAHR0TGNQQY9RQFCVQDEXKMGYYRXWR6QTWTNNA9X8GGRG53WZ4HA2CPWNR5AJMH9GA0DZAGX4PWLT2VYP4QXQYETYXXQ6ZVYPNCXQXCTRDSCCR93S9YXQXMMRDVCJYVPQPSPKXUR0PSV5GETKD93K2NMHDEJHYST4W35X2MN5D93KZARFDAHRQZGVQ3HKGETVQYQSZVP2PSZX7UM8DCCJYVPQPSPKXUR0PSV5GETKD93K2NMHDEJHYST4W35X2MN5D93KZARFDAHRQPCVQFHKZQGPQYCZJRQRDA4KGVFZXQSQCQMRWPHSCX2YV4MXJCM9FAMKUETJG96HG6R9DE6XJCMPW35K7MSX8QZGYP35XXPQVVPSSGZCZRQZWF4NRQS90YCQKRQRVF5KGPQYMXELKYFSSGZ2JRQRWP6KYPYZQJSYL72P5P9ZJF4Y84ZSQ5ZDQ7J273FJGA4NDDN4DYGWD9LDS46VMX4AKTWGQU440FY5SGCPCQ9WFGSE4CPTC6WRPW5SSW0RAZLLZVRCX4ZZS26RYH06QWTFCQLAA4YF4VPMUJ3TCD8YQLG2HQ4AXU3XFMGVUX9KHYGJXE29HWC5KWE7S99GT0CGZ28RVANT53LCWUPZZNWYD3XH5URGJQQP5CKJY2MJCAFYGPVXDTRNS8WHGJLVVNZ63JPFH90SRVE940GF73YQFU95HQR86K8938YUWD8HXPV4R7UDEG5EM8E9RPK2CM9PUWS6EGS7CFEQM7ZQGFPDF3CVCPW9YSQ6ZHCPLL9ZNJK3C0S6V452M29F6S663T3FX7L78VK8CJ8ZKQ5TVMGSKR58JA2A2Q0QF2ZFCXFG0FTPTYZ6ZJHTSZT853KQNC4MVDTN4C0S3ZVE829CJ2VMRKJDK0QTYCAP8K4L8X79SW6PJF7R09Z2J5EZGPU5G9358SU88HZKCL7FK8N5SM798253RWEFACM04NR6MAZ6T86RY7XX5E23MGE2Z5U3DYUR37V6TXDMCZM5S5YP02S2VAU3YTMY93S9FZXQ9VYJL93CZKT687QGG923SQV6HJ6N9LNEXZETD4VKTX0VQCR52KV96VG6CX3RZ4309XL60QFZAE462HXVULEFYERDEPGGPWDJNXR2SG7GUF0T3TNNW6ERRV74L9MZVKYE3LESGX4V5TKPQPLT23XW5KZPMU4EXSHEDQE02SZZT3TGQPCVC0J34LWWRJEKJ2KVPV792D9U2R2F3ESXZGHV4FDPX8QUXV9TA7HRTUL6S6EWYD8Y49WY9KXVTR7Q2HRVJGPCSLZU6A9XLXR2XEUHJASFG6KPCW7K6Y3UVKEZHX7ZZ4R78D9J2URF5KFUYKV2FFG490S25DJJ9PY97ZMN5CPC07VJDYNG4D352CDFVVNKT4DQ9M9QY0PT024UQGVQMDS56WQRWUFCTSK4W3KQSU6ZPGG0HS23URR2RXA4RGENYF8587QU3Y4JW0E356F9QT33UYN66UA5GRTCFAQ9WHG4WNDQ5ZEUFUQ3K09N82PXKXYPV6VWGQXYN56M9LF46EQKEY0UK406MQ0T4PMZS822F8JH8YTJF0P06HQF6PFCGY6HHNHHVKR7FV3KHVGA4GCDFV6N8VY4F2ZK4F89008Q837W35NKRL36YGJ7HVN7UK0J0434Y8PYVQ5FWWE3XSUUL9F5Q3FPQ6P9J3VKX0QRSUDPFVY537R5L2SX2035XAYQYEQZH32GJFQM3XGZVAW2C5AUFGGG4SD6SNQF5KDT252Q83PN5649C08SCATJADPZADE6WDDGPGQJ3SQ32QVJ4UC4PDUQ37K95K9WS722S5KQ8Q5YKF3ZEZXAZX7HYVW4S7J29C9TPAET9LLZ2DH88TYVL7EM2NC39MXRQ000ZWLR6Q9528Y4G3434HCQFL48SKFK5W0UXVXXFL2TCTD6WVK8D8FZRYC48HREV09XNP8EQY8JRWUJAQXAWE2P6LC3XXEKDK9ZNVNS59W05QYRUWPX6VL8ZUUTVMFAS46F4Y2GN6NTV5XCX2T9HVTCGPHU243WZX5FETJ2J5SPCG0UT985NYGTRHPTYF89CJ4MTQVMU9F0YEQW8LGZG5XSFKWXWPY6HX0FARR9U5NEXTCHQKWGRQRDCDRJPV3JSY6Z55LMNKA73NETUQHZFVF07ATKRADPWNEYS3QHDGWLCG4XXXT3DEMC0L86C7SFTZFQ8AE2QJYHEQLFFTWXRVJZSY3ASZVTFRV6QYASZMDWNTJ8QJH76CC28FTHX5V9JLMHV2SUYL5GRFPRHTP8VM6X6DVC6Z39V67D26NAP0QHCAD9GDDZ7U6XLCCQSRQRWF4K7QSPQQCQWRQZDD6QYQGDXPTQCQNHDVZ9QUG2UK473QPAJECGRES2SZA93E538MSPAX7RKJF3F2DF2EWXAFTW034KQCU8FUGFKAEGA8F26P07X4JW72SNPFG7Z9X9TQDPK4GM90V37F3MA2K5LD95T0TX2TPXK7N7GVQ8PSPXYCCZQYYNQPCVQF4HVQSPQGCPWRQRDD5KGPQSWP3ARZ5QQ48GHFLADPLXJNFD7SCZWRQRWF4K6PPQ27MY52L2468579TQMWUY0203T06HKFLQ88PTVJUHYMN885DFQCDRPQDGPSPX2EP3SXSNPQV7PSPKZCMVXXQEVVPFPSPK7CMTXY3RQGQVQD3HQMCVR9ZX2ANFVDJ57AMWV4EYZAT5DPJKUARFVDSHG6T0DCCQJRQYDAJX2MQPQYQNQ2SVQ3HHXEMWXY3RQGQVQD3HQMCVR9ZX2ANFVDJ57AMWV4EYZAT5DPJKUARFVDSHG6T0DCCQWRQZDASSZQGPXQ5SCQM0DDJRZG3SYQXQXCMSDUXPJ3R9WE5KXE20WAHX2UJPW46XSETWW35KXCT5D9HKUE4NC9Y",
          crypto: crypto)
      )
    }

    func testIdentity_PQ_TrailingData() throws {
      XCTAssertThrowsError(
        try Identity(
          ageIdentity:
            "AGE-PLUGIN-SE-1QX4SFQSP5UCCYQDRXZQL2RQZWF4NRQ0WXQ9SCQMZD9JQGPXEK0A3ZVZGPSPHQATZQ3QSFKTDKL05ZHQ9C5DT08NQWDWL69JJL8TEEM5MAEXP3NLVNPQHQC0PG59R7KFNXXLHLHP3XJRGGSA0FCG7294M48AXTFRY6E6M6E37GEUNQZQVQDEXKMCZQYQRQPCVQF4HGQSPQSCZURQZWA4SG2ZXNF8DVRVMZ8TSDUF8DDPPWL5QNM9Z503P5KGJ4JVV86AEMAP8XZPX0W50AH5G7JPSQUXQYCNRQGQSJVQ8PSPXKASZQYPRQ9CVQD4KJEQYZRQDD3QJLH3YCN9SAHR0TGNQQY9RQFCVQDEXKMGYYRXWR6QTWTNNA9X8GGRG53WZ4HA2CPWNR5AJMH9GA0DZAGX4PWLT2VYP4QXQYETYXXQ6ZVYPNCXQXCTRDSCCR93S9YXQXMMRDVCJYVPQPSPKXUR0PSV5GETKD93K2NMHDEJHYST4W35X2MN5D93KZARFDAHRQZGVQ3HKGETVQYQSZVP2PSZX7UM8DCCJYVPQPSPKXUR0PSV5GETKD93K2NMHDEJHYST4W35X2MN5D93KZARFDAHRQPCVQFHKZQGPQYCZJRQRDA4KGVFZXQSQCQMRWPHSCX2YV4MXJCM9FAMKUETJG96HG6R9DE6XJCMPW35K7MSX8QZGYP35XXPQVVPSSGZCZRQZWF4NRQS90YCQKRQRVF5KGPQYMXELKYFSSGZ2JRQRWP6KYPYZQJSYL72P5P9ZJF4Y84ZSQ5ZDQ7J273FJGA4NDDN4DYGWD9LDS46VMX4AKTWGQU440FY5SGCPCQ9WFGSE4CPTC6WRPW5SSW0RAZLLZVRCX4ZZS26RYH06QWTFCQLAA4YF4VPMUJ3TCD8YQLG2HQ4AXU3XFMGVUX9KHYGJXE29HWC5KWE7S99GT0CGZ28RVANT53LCWUPZZNWYD3XH5URGJQQP5CKJY2MJCAFYGPVXDTRNS8WHGJLVVNZ63JPFH90SRVE940GF73YQFU95HQR86K8938YUWD8HXPV4R7UDEG5EM8E9RPK2CM9PUWS6EGS7CFEQM7ZQGFPDF3CVCPW9YSQ6ZHCPLL9ZNJK3C0S6V452M29F6S663T3FX7L78VK8CJ8ZKQ5TVMGSKR58JA2A2Q0QF2ZFCXFG0FTPTYZ6ZJHTSZT853KQNC4MVDTN4C0S3ZVE829CJ2VMRKJDK0QTYCAP8K4L8X79SW6PJF7R09Z2J5EZGPU5G9358SU88HZKCL7FK8N5SM798253RWEFACM04NR6MAZ6T86RY7XX5E23MGE2Z5U3DYUR37V6TXDMCZM5S5YP02S2VAU3YTMY93S9FZXQ9VYJL93CZKT687QGG923SQV6HJ6N9LNEXZETD4VKTX0VQCR52KV96VG6CX3RZ4309XL60QFZAE462HXVULEFYERDEPGGPWDJNXR2SG7GUF0T3TNNW6ERRV74L9MZVKYE3LESGX4V5TKPQPLT23XW5KZPMU4EXSHEDQE02SZZT3TGQPCVC0J34LWWRJEKJ2KVPV792D9U2R2F3ESXZGHV4FDPX8QUXV9TA7HRTUL6S6EWYD8Y49WY9KXVTR7Q2HRVJGPCSLZU6A9XLXR2XEUHJASFG6KPCW7K6Y3UVKEZHX7ZZ4R78D9J2URF5KFUYKV2FFG490S25DJJ9PY97ZMN5CPC07VJDYNG4D352CDFVVNKT4DQ9M9QY0PT024UQGVQMDS56WQRWUFCTSK4W3KQSU6ZPGG0HS23URR2RXA4RGENYF8587QU3Y4JW0E356F9QT33UYN66UA5GRTCFAQ9WHG4WNDQ5ZEUFUQ3K09N82PXKXYPV6VWGQXYN56M9LF46EQKEY0UK406MQ0T4PMZS822F8JH8YTJF0P06HQF6PFCGY6HHNHHVKR7FV3KHVGA4GCDFV6N8VY4F2ZK4F89008Q837W35NKRL36YGJ7HVN7UK0J0434Y8PYVQ5FWWE3XSUUL9F5Q3FPQ6P9J3VKX0QRSUDPFVY537R5L2SX2035XAYQYEQZH32GJFQM3XGZVAW2C5AUFGGG4SD6SNQF5KDT252Q83PN5649C08SCATJADPZADE6WDDGPGQJ3SQ32QVJ4UC4PDUQ37K95K9WS722S5KQ8Q5YKF3ZEZXAZX7HYVW4S7J29C9TPAET9LLZ2DH88TYVL7EM2NC39MXRQ000ZWLR6Q9528Y4G3434HCQFL48SKFK5W0UXVXXFL2TCTD6WVK8D8FZRYC48HREV09XNP8EQY8JRWUJAQXAWE2P6LC3XXEKDK9ZNVNS59W05QYRUWPX6VL8ZUUTVMFAS46F4Y2GN6NTV5XCX2T9HVTCGPHU243WZX5FETJ2J5SPCG0UT985NYGTRHPTYF89CJ4MTQVMU9F0YEQW8LGZG5XSFKWXWPY6HX0FARR9U5NEXTCHQKWGRQRDCDRJPV3JSY6Z55LMNKA73NETUQHZFVF07ATKRADPWNEYS3QHDGWLCG4XXXT3DEMC0L86C7SFTZFQ8AE2QJYHEQLFFTWXRVJZSY3ASZVTFRV6QYASZMDWNTJ8QJH76CC28FTHX5V9JLMHV2SUYL5GRFPRHTP8VM6X6DVC6Z39V67D26NAP0QHCAD9GDDZ7U6XLCCQSRQRWF4K7QSPQQCQWRQZDD6QYQGDXPTQCQNHDVZ9QUG2UK473QPAJECGRES2SZA93E538MSPAX7RKJF3F2DF2EWXAFTW034KQCU8FUGFKAEGA8F26P07X4JW72SNPFG7Z9X9TQDPK4GM90V37F3MA2K5LD95T0TX2TPXK7N7GVQ8PSPXYCCZQYYNQPCVQF4HVQSPQGCPWRQRDD5KGPQSWP3ARZ5QQ48GHFLADPLXJNFD7SCZWRQRWF4K6PPQ27MY52L2468579TQMWUY0203T06HKFLQ88PTVJUHYMN885DFQCDRPQDGPSPX2EP3SXSNPQV7PSPKZCMVXXQEVVPFPSPK7CMTXY3RQGQVQD3HQMCVR9ZX2ANFVDJ57AMWV4EYZAT5DPJKUARFVDSHG6T0DCCQJRQYDAJX2MQPQYQNQ2SVQ3HHXEMWXY3RQGQVQD3HQMCVR9ZX2ANFVDJ57AMWV4EYZAT5DPJKUARFVDSHG6T0DCCQWRQZDASSZQGPXQ5SCQM0DDJRZG3SYQXQXCMSDUXPJ3R9WE5KXE20WAHX2UJPW46XSETWW35KXCT5D9HKUQGRSK4DD",
          crypto: crypto)
      )
    }
  #endif
}

final class GenerateKeyTests: XCTestCase {
  var stream = MemoryStream()
  var crypto = DummyCrypto()

  override func setUp() {
    stream = MemoryStream()
    crypto = DummyCrypto()
  }

  func testGenerate() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    let result = try plugin.generateKey(
      accessControl: .anyBiometryOrPasscode, recipientType: .se,
      now: Date(timeIntervalSinceReferenceDate: -123456789.0)
    )
    XCTAssertEqual(
      """
      # created: 1997-02-02T02:26:51Z
      # access control: any biometry or passcode
      # public key: age1se1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20kjmseq4
      AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG

      """, result.0)
    XCTAssertEqual(
      "age1se1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20kjmseq4", result.1)
  }

  func testGenerate_AnyBiometryAndPasscode() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    let result = try plugin.generateKey(
      accessControl: .anyBiometryAndPasscode,
      recipientType: .se,
      now: Date(timeIntervalSinceReferenceDate: -123456789.0))
    XCTAssertEqual(
      """
      # created: 1997-02-02T02:26:51Z
      # access control: any biometry and passcode
      # public key: age1se1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20kjmseq4
      AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG

      """, result.0)
    XCTAssertEqual(
      "age1se1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20kjmseq4", result.1)
  }

  func testGenerate_CurrentBiometry() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    let result = try plugin.generateKey(
      accessControl: .currentBiometry, recipientType: .se,
      now: Date(timeIntervalSinceReferenceDate: -123456789.0))
    XCTAssertEqual(
      """
      # created: 1997-02-02T02:26:51Z
      # access control: current biometry
      # public key: age1se1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20kjmseq4
      AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG

      """, result.0)
    XCTAssertEqual(
      "age1se1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20kjmseq4", result.1)
  }

  func testGenerate_NoSecureEnclaveSupport() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    crypto.isSecureEnclaveAvailable = false
    XCTAssertThrowsError(
      try plugin.generateKey(
        accessControl: .anyBiometryOrPasscode,
        recipientType: .se,
        now: Date(timeIntervalSinceReferenceDate: -123456789.0))
    ) { error in
      XCTAssertEqual(Plugin.Error.seUnsupported, error as! Plugin.Error)
    }
  }

  func testGenerate_TagRecipient() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    let result = try plugin.generateKey(
      accessControl: .anyBiometryOrPasscode, recipientType: .tag,
      now: Date(timeIntervalSinceReferenceDate: -123456789.0)
    )
    XCTAssertEqual(
      """
      # created: 1997-02-02T02:26:51Z
      # access control: any biometry or passcode
      # public key: age1tag1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20k7ux6zq
      AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG

      """, result.0)
    XCTAssertEqual(
      "age1tag1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20k7ux6zq", result.1)
  }

  #if compiler(>=6.2)
    func testGenerate_TagPQRecipient() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)
      let result = try plugin.generateKey(
        accessControl: .anyBiometryOrPasscode, recipientType: .tag,
        now: Date(timeIntervalSinceReferenceDate: -123456789.0),
        pq: true
      )
      XCTAssertEqual(
        """
        # created: 1997-02-02T02:26:51Z
        # access control: any biometry or passcode
        # public key: age1tag1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20k7ux6zq
        # public key (post-quantum): age1tagpq1xcpgv4y9vej72w8vuv64r3ap0refvqz6w6cdj8wt8q9s6cdkg7nvhegx9tq3kzc2zdv2g4y5vcmvgumtk0vgt0w8x5htj93tznjxdxj5y0nuw357wt8hhqw0x6tjs2nrgvagp2yzg3utp9rv6dzxfyf8pd0p53j8n2390qqxgugf9xycgpzxgk8z7xrapg5wzmur7qy4gmtmwlrf67cdhaecde64qlwjcc73sr97g4zq3cezwarsjr55relhck8756nm84jkl4zq6fj6chxwdy84cacnfztjqnwx3h2up085xd7vp3nw8aduhn790haxphm42dtlwjnlxpyca9n9fvz8trdspgwgvqq9ujc2aj5zkvp5sdfghx2ujw4axrqvsw9ntzrrveexrnttntqctdq5snrv2zhq0703yzud2n9excf9qjcumsymk5jcny428jcqj2m0ecmk36jxz5fksdkxpw8dh4f4u3u8f8h3cjqgtxk8k649x23etexrmgm5n9k4xacynznsedtr524t7c3zy33wvrlj25pesvshcvanvg4jqpk7kxd0tdzsxemna7unek8kwwhksud0w9heugyfdzk82ngc0sp5vxlupswupde7n0tvy7uqs3zedps48yyvusykah4hxzm4pqlx3td63ys5edvah42ewyw3va06q0zzdd2md32jrspjtv6cqdtz2ymjdwp5hzg6jng4zwf5ywuek44knvezzj6ul0cpwpw8ypms9qtk6rya4s5y2pyhtdps2tscg8lct2p974g3ufc69fug2v92czf5d9qhyqn0ypsfkqjkp22nn08cdyc575x2x7uu63nf345lzver77kpdx78veuzr9xs2dlnh24srwuth77ynz53wjs2ngjpkdq8ty8y0yq8hlr67c7fphx8t0fq3rxxkmp7wu7r75skgzl4xaxw2xkawqpznmrx5atnysxsslukg8q9waj822dr6avk9rju5wltp9dl5fjmrr394mzjcqn0fd5ay6756q32w5jhl8uh2z25287nt37lkuqpunv5gmv2ftsmkhukw0qf75uwmzcjnwp4pgf5w93ng7k0ukxx9lzzqyh2d6738tfjj9j6e7c46l9ceg2regvjyp3pmpdamy2m6dzc69wvdw90kkykryvduzyzhlwy7qqu48nvj7rc74ceafc0vyskka4js64hcryjgk7nzsnefydpj6p52aqvgkyq8smpdf5u0utvay62vcj9zxwt5dhsa2qa4zpzszeg56cag4znrz0m2ekq5hdhhecf0uf85uqmg503sd5u9v6pv93t0dnw8x3r6c9wx55txh56k9eyj3343gzu7c8266wr865gkg04wz8zwdeygepwhu9wuvumkxsu3afgdfjnejwe2gtmpsa502vvyc0352evxqjcw2jal8fjuzansezsvf44ckgueqd8zr3kcqgx9kfpghpgp9gvqxgex0gmjffmhxhkh22fsqlx3pf2eh3r20fx0tn63zqylyszhkqdt5kqytgm0309c06hv5vqm5yvgksrlxq640yv294x2y9gtk5z5wujrh3czg8jzpvutfschc95tens366mgwg9q96ztdw4lyd2aw4uygcu4vnxqhehtderaefcsf4qf92sqjvk8p4kuffykkth80rhufw5nw5z592pqw7hgxkw22uhaa4m47tcgd7www48j3tgt2p5nqgc8wzd9r0fpyemp96thxcuwh2h00qt5pp20yqhzdjhzrncd2sgwqtk22sx8vseveggfy2e0wgx46zmv026pxu7e9n6gg9tqvanyrnjy554yc6s74mplurdzyq7fyfv8hnnvxfjwjue6lzkk377jz5mqu80qcq74jgy8my83jjpu2zlgzrm0uzu7uwwf6caftd6mvehrg2ttupzjxttjnakj39ygt467wqrt0tglqf26ll78ut7lwyunqg5xslqyvs5n27ghncwl5lzs
        AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGR3NVZR9HRCFXK0A2U2KFF38NHPT46JPLY6R5GLA2SRAJC0EFFTAY5MQ2DW7SXUCEMJX8VJD7KWG6Y62CS2L44YUU5TG54TH9ZK6U8JCGYJD4J

        """, result.0)
      XCTAssertEqual(
        "age1tagpq1xcpgv4y9vej72w8vuv64r3ap0refvqz6w6cdj8wt8q9s6cdkg7nvhegx9tq3kzc2zdv2g4y5vcmvgumtk0vgt0w8x5htj93tznjxdxj5y0nuw357wt8hhqw0x6tjs2nrgvagp2yzg3utp9rv6dzxfyf8pd0p53j8n2390qqxgugf9xycgpzxgk8z7xrapg5wzmur7qy4gmtmwlrf67cdhaecde64qlwjcc73sr97g4zq3cezwarsjr55relhck8756nm84jkl4zq6fj6chxwdy84cacnfztjqnwx3h2up085xd7vp3nw8aduhn790haxphm42dtlwjnlxpyca9n9fvz8trdspgwgvqq9ujc2aj5zkvp5sdfghx2ujw4axrqvsw9ntzrrveexrnttntqctdq5snrv2zhq0703yzud2n9excf9qjcumsymk5jcny428jcqj2m0ecmk36jxz5fksdkxpw8dh4f4u3u8f8h3cjqgtxk8k649x23etexrmgm5n9k4xacynznsedtr524t7c3zy33wvrlj25pesvshcvanvg4jqpk7kxd0tdzsxemna7unek8kwwhksud0w9heugyfdzk82ngc0sp5vxlupswupde7n0tvy7uqs3zedps48yyvusykah4hxzm4pqlx3td63ys5edvah42ewyw3va06q0zzdd2md32jrspjtv6cqdtz2ymjdwp5hzg6jng4zwf5ywuek44knvezzj6ul0cpwpw8ypms9qtk6rya4s5y2pyhtdps2tscg8lct2p974g3ufc69fug2v92czf5d9qhyqn0ypsfkqjkp22nn08cdyc575x2x7uu63nf345lzver77kpdx78veuzr9xs2dlnh24srwuth77ynz53wjs2ngjpkdq8ty8y0yq8hlr67c7fphx8t0fq3rxxkmp7wu7r75skgzl4xaxw2xkawqpznmrx5atnysxsslukg8q9waj822dr6avk9rju5wltp9dl5fjmrr394mzjcqn0fd5ay6756q32w5jhl8uh2z25287nt37lkuqpunv5gmv2ftsmkhukw0qf75uwmzcjnwp4pgf5w93ng7k0ukxx9lzzqyh2d6738tfjj9j6e7c46l9ceg2regvjyp3pmpdamy2m6dzc69wvdw90kkykryvduzyzhlwy7qqu48nvj7rc74ceafc0vyskka4js64hcryjgk7nzsnefydpj6p52aqvgkyq8smpdf5u0utvay62vcj9zxwt5dhsa2qa4zpzszeg56cag4znrz0m2ekq5hdhhecf0uf85uqmg503sd5u9v6pv93t0dnw8x3r6c9wx55txh56k9eyj3343gzu7c8266wr865gkg04wz8zwdeygepwhu9wuvumkxsu3afgdfjnejwe2gtmpsa502vvyc0352evxqjcw2jal8fjuzansezsvf44ckgueqd8zr3kcqgx9kfpghpgp9gvqxgex0gmjffmhxhkh22fsqlx3pf2eh3r20fx0tn63zqylyszhkqdt5kqytgm0309c06hv5vqm5yvgksrlxq640yv294x2y9gtk5z5wujrh3czg8jzpvutfschc95tens366mgwg9q96ztdw4lyd2aw4uygcu4vnxqhehtderaefcsf4qf92sqjvk8p4kuffykkth80rhufw5nw5z592pqw7hgxkw22uhaa4m47tcgd7www48j3tgt2p5nqgc8wzd9r0fpyemp96thxcuwh2h00qt5pp20yqhzdjhzrncd2sgwqtk22sx8vseveggfy2e0wgx46zmv026pxu7e9n6gg9tqvanyrnjy554yc6s74mplurdzyq7fyfv8hnnvxfjwjue6lzkk377jz5mqu80qcq74jgy8my83jjpu2zlgzrm0uzu7uwwf6caftd6mvehrg2ttupzjxttjnakj39ygt467wqrt0tglqf26ll78ut7lwyunqg5xslqyvs5n27ghncwl5lzs",
        result.1)
    }
  #endif
}

final class GenerateRecipientsTests: XCTestCase {
  var stream = MemoryStream()
  var crypto = DummyCrypto()

  override func setUp() {
    stream = MemoryStream()
    crypto = DummyCrypto()
  }

  func testGenerate() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    let result = try plugin.generateRecipients(
      input: """
        # Comment 1
        AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG
        """,
      recipientType: .se
    )
    XCTAssertEqual(
      """
      age1se1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20kjmseq4
      """, result)
  }

  func testGenerate_P256Tag() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    let result = try plugin.generateRecipients(
      input: """
        # Comment 1
        AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG
        """,
      recipientType: .tag
    )
    XCTAssertEqual(
      """
      age1tag1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20k7ux6zq
      """, result)
  }

  #if compiler(>=6.2)
    func testGenerate_P256TagPQ() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)
      let result = try plugin.generateRecipients(
        input: """
          # Comment 1
          AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGR3NVZR9HRCFXK0A2U2KFF38NHPT46JPLY6R5GLA2SRAJC0EFFTAY5MQ2DW7SXUCEMJX8VJD7KWG6Y62CS2L44YUU5TG54TH9ZK6U8JCGYJD4J
          """,
        recipientType: .tag,
        pq: true
      )
      XCTAssertEqual(
        """
        age1tagpq1xcpgv4y9vej72w8vuv64r3ap0refvqz6w6cdj8wt8q9s6cdkg7nvhegx9tq3kzc2zdv2g4y5vcmvgumtk0vgt0w8x5htj93tznjxdxj5y0nuw357wt8hhqw0x6tjs2nrgvagp2yzg3utp9rv6dzxfyf8pd0p53j8n2390qqxgugf9xycgpzxgk8z7xrapg5wzmur7qy4gmtmwlrf67cdhaecde64qlwjcc73sr97g4zq3cezwarsjr55relhck8756nm84jkl4zq6fj6chxwdy84cacnfztjqnwx3h2up085xd7vp3nw8aduhn790haxphm42dtlwjnlxpyca9n9fvz8trdspgwgvqq9ujc2aj5zkvp5sdfghx2ujw4axrqvsw9ntzrrveexrnttntqctdq5snrv2zhq0703yzud2n9excf9qjcumsymk5jcny428jcqj2m0ecmk36jxz5fksdkxpw8dh4f4u3u8f8h3cjqgtxk8k649x23etexrmgm5n9k4xacynznsedtr524t7c3zy33wvrlj25pesvshcvanvg4jqpk7kxd0tdzsxemna7unek8kwwhksud0w9heugyfdzk82ngc0sp5vxlupswupde7n0tvy7uqs3zedps48yyvusykah4hxzm4pqlx3td63ys5edvah42ewyw3va06q0zzdd2md32jrspjtv6cqdtz2ymjdwp5hzg6jng4zwf5ywuek44knvezzj6ul0cpwpw8ypms9qtk6rya4s5y2pyhtdps2tscg8lct2p974g3ufc69fug2v92czf5d9qhyqn0ypsfkqjkp22nn08cdyc575x2x7uu63nf345lzver77kpdx78veuzr9xs2dlnh24srwuth77ynz53wjs2ngjpkdq8ty8y0yq8hlr67c7fphx8t0fq3rxxkmp7wu7r75skgzl4xaxw2xkawqpznmrx5atnysxsslukg8q9waj822dr6avk9rju5wltp9dl5fjmrr394mzjcqn0fd5ay6756q32w5jhl8uh2z25287nt37lkuqpunv5gmv2ftsmkhukw0qf75uwmzcjnwp4pgf5w93ng7k0ukxx9lzzqyh2d6738tfjj9j6e7c46l9ceg2regvjyp3pmpdamy2m6dzc69wvdw90kkykryvduzyzhlwy7qqu48nvj7rc74ceafc0vyskka4js64hcryjgk7nzsnefydpj6p52aqvgkyq8smpdf5u0utvay62vcj9zxwt5dhsa2qa4zpzszeg56cag4znrz0m2ekq5hdhhecf0uf85uqmg503sd5u9v6pv93t0dnw8x3r6c9wx55txh56k9eyj3343gzu7c8266wr865gkg04wz8zwdeygepwhu9wuvumkxsu3afgdfjnejwe2gtmpsa502vvyc0352evxqjcw2jal8fjuzansezsvf44ckgueqd8zr3kcqgx9kfpghpgp9gvqxgex0gmjffmhxhkh22fsqlx3pf2eh3r20fx0tn63zqylyszhkqdt5kqytgm0309c06hv5vqm5yvgksrlxq640yv294x2y9gtk5z5wujrh3czg8jzpvutfschc95tens366mgwg9q96ztdw4lyd2aw4uygcu4vnxqhehtderaefcsf4qf92sqjvk8p4kuffykkth80rhufw5nw5z592pqw7hgxkw22uhaa4m47tcgd7www48j3tgt2p5nqgc8wzd9r0fpyemp96thxcuwh2h00qt5pp20yqhzdjhzrncd2sgwqtk22sx8vseveggfy2e0wgx46zmv026pxu7e9n6gg9tqvanyrnjy554yc6s74mplurdzyq7fyfv8hnnvxfjwjue6lzkk377jz5mqu80qcq74jgy8my83jjpu2zlgzrm0uzu7uwwf6caftd6mvehrg2ttupzjxttjnakj39ygt467wqrt0tglqf26ll78ut7lwyunqg5xslqyvs5n27ghncwl5lzs
        """, result)
    }
  #endif

  func testGenerate_P256TagPQ_MissingPQ() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    XCTAssertThrowsError(
      try plugin.generateRecipients(
        input: """
          # Comment 1
          AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG
          """,
        recipientType: .tag,
        pq: true
      ))
  }

  func testGenerate_MultipleLines() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    let result = try plugin.generateRecipients(
      input: """
        # Comment 1

        AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG

        # Comment 2

        AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG
        """,
      recipientType: .se
    )
    XCTAssertEqual(
      """
      age1se1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20kjmseq4
      age1se1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lw6hta9l
      """, result)
  }

  func testGenerate_InvalidCharacter() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    XCTAssertThrowsError(
      try plugin.generateRecipients(
        input: """
          - Comment 1
          AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG
          """,
        recipientType: .se
      ))
  }

  func testGenerate_InvalidPrivateKey() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    XCTAssertThrowsError(
      try plugin.generateRecipients(
        input: """
          AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VH
          """,
        recipientType: .se
      ))
  }

  func testGenerate_UnknownPrivateKeyType() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    XCTAssertThrowsError(
      try plugin.generateRecipients(
        input: """
          AGE-SECRET-KEY-18GRJ0APHQRYQ3FX60Y3P3TSUMSCQ0NE6HCA23PKNXTPA6RQSND2SPSLF4W
          """,
        recipientType: .se
      )
    ) { error in
      XCTAssertEqual(Plugin.Error.unknownHRP("AGE-SECRET-KEY-"), error as! Plugin.Error)
    }
  }
}

final class RecipientV1Tests: XCTestCase {
  var stream = MemoryStream()
  var crypto = DummyCrypto()

  override func setUp() {
    stream = MemoryStream()
    crypto = DummyCrypto()
  }

  // Just a test to get the identities of the test keys used in this test
  func testKeys() throws {
    let key1 = try! Identity(
      ageIdentity:
        "AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG",
      crypto: crypto)

    XCTAssertEqual(
      "OSe+zDK18qF0UrjxYVkmwvxyEdxZHp9F69rElj8bKS8",
      key1.p256PrivateKey.dataRepresentation.base64RawEncodedString())
    XCTAssertEqual(
      "age1se1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lw6hta9l",
      key1.recipient.ageRecipient(type: .se))
    XCTAssertEqual(
      "age1tag1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lwksa782",
      key1.recipient.ageRecipient(type: .tag))

    let key2 = try! Identity(
      ageIdentity:
        "AGE-PLUGIN-SE-1JQDEPT8UN77Z4Q2UNERWRQRY4RG3RK6DV7YG0R562HKY2TDQCNWSREKAW7",
      crypto: crypto)
    XCTAssertEqual(
      "kBuQrPyfvCqBXJ5G4YBkqNER201niIeOmlXsRS2gxN0",
      key2.p256PrivateKey.dataRepresentation.base64RawEncodedString())
    XCTAssertEqual(
      "age1se1q0mm28s88km3d8fvwve26xg4tt26cqamhxm79g9xvmw0f2erawj752upj6l",
      key2.recipient.ageRecipient(type: .se))
    XCTAssertEqual(
      "age1tag1q0mm28s88km3d8fvwve26xg4tt26cqamhxm79g9xvmw0f2erawj75xmh3c2",
      key2.recipient.ageRecipient(type: .tag))

    #if compiler(>=6.2)
      let pqkey1 = try! Identity(
        ageIdentity:
          "AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGQTXY09DTD6G9NF4GDLPJK5RKC4KHE6GJW5ZK3QT5M026WN6LKLNULCPFD57EE5WZWWKMGPUZJG2Q6Z235TZMSPLG50WQUC875N87PJ6685E57",
        crypto: crypto)
      XCTAssertEqual(
        "N2WRutxd1Ed0l4piqArI2gKYSTG7peE8BYBrLLV7YjQ",
        pqkey1.p256PrivateKey.dataRepresentation.base64RawEncodedString())
      XCTAssertEqual(
        "FmI8rVt0gs01Q34ZWoO2K2vnSJOoK0QLpt6tOnr9vz5/AUtp7OaOE51toDwUkKBoSo0WLcA/RR7gcwf1Jn8GWg",
        pqkey1.mlkemPrivateKey!.dataRepresentation.base64RawEncodedString())
      XCTAssertEqual(
        "age1tag1qvlvs7x2g83gtaqg0dlstnm3ee8tr49dhtdnxudpfd0sy2gedw20k7ux6zq",
        pqkey1.recipient.ageRecipient(type: .tag))
      XCTAssertEqual(
        "age1tagpq192gcyxhj9t7jfrspm3qgvurfuafxvfgqjcy2xdr6zmqedjaxux3y7ndr9y5desly4z5agxr34p92lqgu2jkh0gga6k35jky7c4wqjp7sp3e9tzq8kply6qrg3fj60vhpcm38f3f6pyf66c38ft65t5rnehnhwj0gnfx7lqcnhs3sgfech48403jv7d4ugsjn5npsru0rdhtyx63gk6r6j0yplenq8reen5lkxzy77cmw273cpgrsd34326qydr52xate6erazhs47vus4efqjeams4vpc39x5t92aepzrcg75eu47apysrxy2lumen5mgmuqktdefxenr7zslrkyuth8cq4ggn7z29kzdfgr9jfnxt9gfp523v93r9cydu9wk6zenemy4wmrkx95kj774km7agy8jpvnf27kv464xuf767n0evt6yzsgq0sxcpl592fenvxyr8cvsyhfsyt048lweqza2quz66aksvhjctm2gv7xzj543ucyfyrf0r4y0uwqhyyqeytddkuy4tut00vsjhrqnpawvdy6mswrav52e5f69wfz8sgrzwh47utkf4ms744c2nfr0pxx0y9x9qa8jxs2ma3jwfug5zdmq6f9ssc2d6vtvjmjg0gynfn6jeyz4gnxljxyu7tzh3zss9yrj6acaxf8a0spw2r63c5eyguu8dtn2afzps9qkdxc20y5zuncmyg0v9s7w2tjla26h6fzvh7egkmfx6aas75pp6uyvv9h8wn0n327r44pdtps7mzrkp0f54assm9ez0qcr6jflel235z8zg4gywc4n6afp2ns5xvk5almfg9t2qxgmwf5r0q2flwgpc4j5cnczq5z7a40rcrs48mpqp95pypjet9xl9kvx9xtyzdn4tl458k4c5yhexzagfp2sh2s8lvmjzwlvuayq7g9pvm3tfhs3zjn3tvahrxphw40lcdgfkantrlje3ghqx5d6zchlq3tf0a9dua5w62j2cgy9xs3ewg6zjteh9pjerre7wvu5zwqmxqckvamqej0whuy4tqwwdytzms67ca8s0gwtzwykyyy8xguwgju9dqu8u9wnd3nzlyggwrygtq6ycce32q4gn68fy93rpk9qm2vm2pc0l9dwdnggerz0xfd52nzh0uqzjplqn2qzgp0k5ql9y9culhmt8gfxmkzdvt0wf50a7rjs2m682kakn3yvdxspzgpujyg3388r4t50s0nyzgkkpdg43wx8fek295e5sl28jmszgy332vugqw3373qt3f4562r23pnucef3fy90tqtv05mzu3y0jxz0cxyd793ya2k2qfmc3seu4avvptvcuq3p9wt82cwjds59w2pspx2dzdmwyuary99wyyxv6pan3s30pufs8c52kq8guslfauc2qppyzjf50wvqzyrj6frl3gkxrgqdw9u2lmnhjsyjzmmwxme3kr4mqnzqtqecwzfpjp3hsp0khfrerfu4u3ytdv9u7rhadey3adhxsx48mm30pekt28k836lkpm9du98ykka2ng2gyg3m6fg27mg4cf9tzwwkfw24xk0crp7wrqfkwz6gjhzkq2u0d5e5qsx9ygpws3jshy0ssw9xtrnrxgtmwv6g5prwk809s3d664m2uvur0rc0nyqek6ug77ext9lkfjpqv5gfqcfv2ckzt8qdduc25pg334s3efgqz8ec7vj39nfevrpk4d9f0w4y722tfjwuqhz7cpaz7ezaylqhs2swhs6vsa6a92fuwzpavryz9fpcn992cd34yng32fsjj8zh397k3qhzg9vfpcc4qr56gnnyz95g4ynzc6f8878m5yqa8d9uqguzcr74lmraamz4jhy06vt4s32axkeqdhtensy8my83jjpu2zlgzrm0uzu7uwwf6caftd6mvehrg2ttupzjxttjnakj39ygt467wqrt0tglqf26ll78ut7lwyunqg5xslqyvs5n27ghncsg3u8h",
        try pqkey1.recipient.ageTagPQRecipient)
    #endif
  }

  func testNothing() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(input: "-> done\n")
    plugin.runRecipientV1()
    XCTAssertEqual("-> done\n", stream.output)
  }

  func testNothing_Labels() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(input: "-> extension-labels\n\n-> done\n")
    plugin.runRecipientV1()
    // No stanzas means there is nothing to label.
    XCTAssertEqual("-> done\n", stream.output)
  }

  func testRecipient() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-recipient age1se1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lw6hta9l

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> done

        -> ok

        """)
    plugin.runRecipientV1()

    XCTAssertEqual(
      """
      -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
      SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
      -> done

      """, stream.output)
  }

  func testRecipient_Invalid() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-recipient age1se192gcyxhj9t7jfrspm3qgvurfuafxvfgqjcy2xdr6zmqedjaxux3y7ndr9y5desly4z5agxr34p92lqgu2jkh0gga6k35jky7c4wqjp7sp3e9tzq8kply6qrg3fj60vhpcm38f3f6pyf66c38ft65t5rnehnhwj0gnfx7lqcnhs3sgfech48403jv7d4ugsjn5npsru0rdhtyx63gk6r6j0yplenq8reen5lkxzy77cmw273cpgrsd34326qydr52xate6erazhs47vus4efqjeams4vpc39x5t92aepzrcg75eu47apysrxy2lumen5mgmuqktdefxenr7zslrkyuth8cq4ggn7z29kzdfgr9jfnxt9gfp523v93r9cydu9wk6zenemy4wmrkx95kj774km7agy8jpvnf27kv464xuf767n0evt6yzsgq0sxcpl592fenvxyr8cvsyhfsyt048lweqza2quz66aksvhjctm2gv7xzj543ucyfyrf0r4y0uwqhyyqeytddkuy4tut00vsjhrqnpawvdy6mswrav52e5f69wfz8sgrzwh47utkf4ms744c2nfr0pxx0y9x9qa8jxs2ma3jwfug5zdmq6f9ssc2d6vtvjmjg0gynfn6jeyz4gnxljxyu7tzh3zss9yrj6acaxf8a0spw2r63c5eyguu8dtn2afzps9qkdxc20y5zuncmyg0v9s7w2tjla26h6fzvh7egkmfx6aas75pp6uyvv9h8wn0n327r44pdtps7mzrkp0f54assm9ez0qcr6jflel235z8zg4gywc4n6afp2ns5xvk5almfg9t2qxgmwf5r0q2flwgpc4j5cnczq5z7a40rcrs48mpqp95pypjet9xl9kvx9xtyzdn4tl458k4c5yhexzagfp2sh2s8lvmjzwlvuayq7g9pvm3tfhs3zjn3tvahrxphw40lcdgfkantrlje3ghqx5d6zchlq3tf0a9dua5w62j2cgy9xs3ewg6zjteh9pjerre7wvu5zwqmxqckvamqej0whuy4tqwwdytzms67ca8s0gwtzwykyyy8xguwgju9dqu8u9wnd3nzlyggwrygtq6ycce32q4gn68fy93rpk9qm2vm2pc0l9dwdnggerz0xfd52nzh0uqzjplqn2qzgp0k5ql9y9culhmt8gfxmkzdvt0wf50a7rjs2m682kakn3yvdxspzgpujyg3388r4t50s0nyzgkkpdg43wx8fek295e5sl28jmszgy332vugqw3373qt3f4562r23pnucef3fy90tqtv05mzu3y0jxz0cxyd793ya2k2qfmc3seu4avvptvcuq3p9wt82cwjds59w2pspx2dzdmwyuary99wyyxv6pan3s30pufs8c52kq8guslfauc2qppyzjf50wvqzyrj6frl3gkxrgqdw9u2lmnhjsyjzmmwxme3kr4mqnzqtqecwzfpjp3hsp0khfrerfu4u3ytdv9u7rhadey3adhxsx48mm30pekt28k836lkpm9du98ykka2ng2gyg3m6fg27mg4cf9tzwwkfw24xk0crp7wrqfkwz6gjhzkq2u0d5e5qsx9ygpws3jshy0ssw9xtrnrxgtmwv6g5prwk809s3d664m2uvur0rc0nyqek6ug77ext9lkfjpqv5gfqcfv2ckzt8qdduc25pg334s3efgqz8ec7vj39nfevrpk4d9f0w4y722tfjwuqhz7cpaz7ezaylqhs2swhs6vsa6a92fuwzpavryz9fpcn992cd34yng32fsjj8zh397k3qhzg9vfpcc4qr56gnnyz95g4ynzc6f8878m5yqa8d9uqguzcr74lmraamz4jhy06vt4s32axkeqdhtensy8my83jjpu2zlgzrm0uzu7uwwf6caftd6mvehrg2ttupzjxttjnakj39ygt467wqrt0tglqf26ll78ut7lwyunqg5xslqyvs5n27ghnc9kddlm

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> done

        -> ok

        """)
    plugin.runRecipientV1()

    XCTAssertEqual(
      """
      -> error recipient 0
      aW52YWxpZCByZWNpcGllbnQ
      -> done

      """, stream.output)
  }

  func testRecipient_P256Tag() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-recipient age1tag1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lwksa782

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> done

        -> ok

        """)
    plugin.runRecipientV1()

    XCTAssertEqual(
      """
      -> recipient-stanza 0 p256tagv2 Dc46tA BD7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7aUSkQuuvOANb1o+BKtf/4/F++4nJgRQ0PgIyFJq8i88
      ioPEc4Xka/kotSSg2A/TrnOVk8r6PFYyp6hb2M6iobY
      -> done

      """, stream.output)
  }

  #if compiler(>=6.2)
    func testRecipient_MLKEM768P256Tag() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-recipient age1tagpq192gcyxhj9t7jfrspm3qgvurfuafxvfgqjcy2xdr6zmqedjaxux3y7ndr9y5desly4z5agxr34p92lqgu2jkh0gga6k35jky7c4wqjp7sp3e9tzq8kply6qrg3fj60vhpcm38f3f6pyf66c38ft65t5rnehnhwj0gnfx7lqcnhs3sgfech48403jv7d4ugsjn5npsru0rdhtyx63gk6r6j0yplenq8reen5lkxzy77cmw273cpgrsd34326qydr52xate6erazhs47vus4efqjeams4vpc39x5t92aepzrcg75eu47apysrxy2lumen5mgmuqktdefxenr7zslrkyuth8cq4ggn7z29kzdfgr9jfnxt9gfp523v93r9cydu9wk6zenemy4wmrkx95kj774km7agy8jpvnf27kv464xuf767n0evt6yzsgq0sxcpl592fenvxyr8cvsyhfsyt048lweqza2quz66aksvhjctm2gv7xzj543ucyfyrf0r4y0uwqhyyqeytddkuy4tut00vsjhrqnpawvdy6mswrav52e5f69wfz8sgrzwh47utkf4ms744c2nfr0pxx0y9x9qa8jxs2ma3jwfug5zdmq6f9ssc2d6vtvjmjg0gynfn6jeyz4gnxljxyu7tzh3zss9yrj6acaxf8a0spw2r63c5eyguu8dtn2afzps9qkdxc20y5zuncmyg0v9s7w2tjla26h6fzvh7egkmfx6aas75pp6uyvv9h8wn0n327r44pdtps7mzrkp0f54assm9ez0qcr6jflel235z8zg4gywc4n6afp2ns5xvk5almfg9t2qxgmwf5r0q2flwgpc4j5cnczq5z7a40rcrs48mpqp95pypjet9xl9kvx9xtyzdn4tl458k4c5yhexzagfp2sh2s8lvmjzwlvuayq7g9pvm3tfhs3zjn3tvahrxphw40lcdgfkantrlje3ghqx5d6zchlq3tf0a9dua5w62j2cgy9xs3ewg6zjteh9pjerre7wvu5zwqmxqckvamqej0whuy4tqwwdytzms67ca8s0gwtzwykyyy8xguwgju9dqu8u9wnd3nzlyggwrygtq6ycce32q4gn68fy93rpk9qm2vm2pc0l9dwdnggerz0xfd52nzh0uqzjplqn2qzgp0k5ql9y9culhmt8gfxmkzdvt0wf50a7rjs2m682kakn3yvdxspzgpujyg3388r4t50s0nyzgkkpdg43wx8fek295e5sl28jmszgy332vugqw3373qt3f4562r23pnucef3fy90tqtv05mzu3y0jxz0cxyd793ya2k2qfmc3seu4avvptvcuq3p9wt82cwjds59w2pspx2dzdmwyuary99wyyxv6pan3s30pufs8c52kq8guslfauc2qppyzjf50wvqzyrj6frl3gkxrgqdw9u2lmnhjsyjzmmwxme3kr4mqnzqtqecwzfpjp3hsp0khfrerfu4u3ytdv9u7rhadey3adhxsx48mm30pekt28k836lkpm9du98ykka2ng2gyg3m6fg27mg4cf9tzwwkfw24xk0crp7wrqfkwz6gjhzkq2u0d5e5qsx9ygpws3jshy0ssw9xtrnrxgtmwv6g5prwk809s3d664m2uvur0rc0nyqek6ug77ext9lkfjpqv5gfqcfv2ckzt8qdduc25pg334s3efgqz8ec7vj39nfevrpk4d9f0w4y722tfjwuqhz7cpaz7ezaylqhs2swhs6vsa6a92fuwzpavryz9fpcn992cd34yng32fsjj8zh397k3qhzg9vfpcc4qr56gnnyz95g4ynzc6f8878m5yqa8d9uqguzcr74lmraamz4jhy06vt4s32axkeqdhtensy8my83jjpu2zlgzrm0uzu7uwwf6caftd6mvehrg2ttupzjxttjnakj39ygt467wqrt0tglqf26ll78ut7lwyunqg5xslqyvs5n27ghncsg3u8h

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> done

          -> ok

          """)
      plugin.runRecipientV1()

      XCTAssertEqual(
        """
        -> recipient-stanza 0 mlkem768p256tagv2 1M+9oA 2oNGI4Qzlu35omot6u2T870FUQLFH1qV2M5n4MHftYmVylCoFxTKjfKcGHfNdiqGPIEeHVPh+b1HpI6qw6bkZhoHQJpFqKFJu5Lf17fU9cFL+DOSfp1IwTjRXCz3RT0Y+l13WeUgY3lIJCtlu1TS/8rts5twGOLzYRfqeceLm7XT/Y7LUIeMBVQeEuFKYGR5IzBpdn+NZlPgTKfqQ5Qv987kWuZ+lIC9pOtfhXGGUPTF18/fG/OGK2arSd4jFzIrjqKEDPlqyDhWTKuBB3FGDByDXrBke0CbuKotvteWzdASiNFTBD8+SKDxqeDQt9RB2uVE3XwmwBNmBaM+0KqHVMuawgeQRrKBtPMk8fR4KXzFcIN46qugqh5eLNtSwVgJ6HUH2fDSQHp0hR2TVdN9+Y1Ry7D1/RahyWHgxFhcDZ8O9PWn1uPqMoHOhc67RdAjpXhaRxKsfjFKYf5vOvnAivbertz7vm8hU6Sp4ueB2NaAh9gG7lJ8AQSq+36Hrh0nZujARV74l6o9HkqkWJCzRNv1Jv69j3gq3AAjb663pTLrkIzVRPmUAqjLMCjR0nmWM304gyq/5glz6BPIoz4jZvDcQGPZVjEiEL6Ljgq473i3xZLyJZ6PMwDyDTlcA75Ipfx8xHYnyQrIrrMo5so7mgiXtI12edEi8DaVpfm111JKUd5POSzGrOtrU3yogaAFkVsS//2R4Jyk8EImiOpWofF1y960+0sY9rMQfzRUxdaH2F1vc+y1VHoazKZC5tuybDCL4Q1+3yiU9OkBAGea+iAZKBkuY8klbcJmTjNGuEwa2xjeqpcmYT5zPGp+2AdcCFa5IBz7AcrPzGMMWpa6BBas55blrzNWJZ+JQkfk72UcBJKl5v7hYznP1Wtgq52OvdMyCERiDiGRKnLwiq4fGarr7szg11tmrbzuB3++uWQUv9YO9COJwy3SQKLbwJ4bO+P31WpaayEFekhMgczhGXk9ibegdkol0jkroXsAz+mW/s6bKR6dlEOwxIJ4MNDXFjjMO7CjGL3XEdQBIV8EiWnx0d1RUlhjg/Okms4lokCdlJbnKAxqiEGmt6iIsJuk61EINmLlUnVAmiJ9jG4ewlLC7G+hZNkKS0Ek1W6rEmWY0oGJZWTD8I70bKKhmZDTxzaY+p5uC4UlIrBzuIu/C0D2mPd1Q4vlcSR2cqWsflXtBcdvImTkZj+xrPj6eT+5Q4rhBqg+edmKvYc0kp2QjOMXIwvrjVW9rwy/SETHAvih+DUo/nBbFfKnR+6lDdR+MXJrfUhX8BaL2eGt2M3GtvWx9eIATf3yGp9O/pUI96p5OGNIjXIqrLYjQ61uK8H0zdtwRRUDpH/Y4GwgNO+Ufw+mdaXl+e2kS0Hqxp6BFdXvoMM7OXttnM8bhMxcVyc3lwubqpAlOQ2lxepwjlkR5q/RYe93f+jbeRcrmeAfxgQEPsh4ykHihfQIe38Fz3HOTrHUrbrbM3GhS18CKRlrlPtpRKRC6684A1vWj4Eq1//j8X77icmBFDQ+AjIUmryLzw
        aXuuJ277xOdB0XORzKDuQe1934QzqIOcSrw5mnWxo+M
        -> done

        """, stream.output)
    }

    func testRecipient_MLKEM768P256Tag_P256Recipient() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-recipient age1tagpq1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lwqvr4p0

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> done

          -> ok

          """)
      plugin.runRecipientV1()

      XCTAssertEqual(
        """
        -> error recipient 0
        aW52YWxpZCByZWNpcGllbnQ
        -> done

        """, stream.output)
    }
  #endif

  func testIdentity_Labels() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> extension-labels

        -> done

        -> ok

        """)
    plugin.runRecipientV1()

    // Non-PQ identities must never claim the "postquantum" label.
    XCTAssertEqual(
      """
      -> recipient-stanza 0 p256tagv2 Dc46tA BD7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7aUSkQuuvOANb1o+BKtf/4/F++4nJgRQ0PgIyFJq8i88
      ioPEc4Xka/kotSSg2A/TrnOVk8r6PFYyp6hb2M6iobY
      -> done

      """, stream.output)
  }

  func testIdentity() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> done

        -> ok

        """)
    plugin.runRecipientV1()

    // Non-PQ identities used as their own recipient must use p256tagv2 (HPKE), not piv-p256.
    XCTAssertEqual(
      """
      -> recipient-stanza 0 p256tagv2 Dc46tA BD7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7aUSkQuuvOANb1o+BKtf/4/F++4nJgRQ0PgIyFJq8i88
      ioPEc4Xka/kotSSg2A/TrnOVk8r6PFYyp6hb2M6iobY
      -> done

      """, stream.output)
  }

  #if compiler(>=6.2)
    func testIdentity_PQ() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGQTXY09DTD6G9NF4GDLPJK5RKC4KHE6GJW5ZK3QT5M026WN6LKLNULCPFD57EE5WZWWKMGPUZJG2Q6Z235TZMSPLG50WQUC875N87PJ6685E57

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> done

          -> ok

          """)
      plugin.runRecipientV1()

      // PQ identities used as their own recipient must use mlkem768p256tagv2, not piv-p256.
      let stanzaHeader = stream.output.split(whereSeparator: \.isNewline).first!
      XCTAssertTrue(stanzaHeader.hasPrefix("-> recipient-stanza 0 mlkem768p256tagv2 "))
    }

    func testIdentity_MixedPQAndNonPQ() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

          -> add-identity AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGQTXY09DTD6G9NF4GDLPJK5RKC4KHE6GJW5ZK3QT5M026WN6LKLNULCPFD57EE5WZWWKMGPUZJG2Q6Z235TZMSPLG50WQUC875N87PJ6685E57

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> done

          -> ok

          -> ok

          """)
      plugin.runRecipientV1()

      // Each identity must use the stanza type matching its own key material, regardless of
      // the other identities present: the non-PQ identity gets p256tagv2 and the PQ identity
      // gets mlkem768p256tagv2. Neither should fall back to piv-p256.
      let headers = stream.output.split(whereSeparator: \.isNewline).filter {
        $0.hasPrefix("-> recipient-stanza")
      }
      XCTAssertEqual(2, headers.count)
      XCTAssertTrue(headers[0].hasPrefix("-> recipient-stanza 0 p256tagv2 "))
      XCTAssertTrue(headers[1].hasPrefix("-> recipient-stanza 0 mlkem768p256tagv2 "))
    }

    func testIdentity_PQ_Labels() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGQTXY09DTD6G9NF4GDLPJK5RKC4KHE6GJW5ZK3QT5M026WN6LKLNULCPFD57EE5WZWWKMGPUZJG2Q6Z235TZMSPLG50WQUC875N87PJ6685E57

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> extension-labels

          -> done

          -> ok

          -> ok

          """)
      plugin.runRecipientV1()

      // PQ-only stanzas must be announced with the "postquantum" label, before the stanzas.
      let lines = stream.output.split(whereSeparator: \.isNewline)
      XCTAssertEqual("-> labels postquantum", lines[0])
      XCTAssertEqual(1, lines.filter { $0.hasPrefix("-> labels") }.count)
      XCTAssertTrue(lines[1].hasPrefix("-> recipient-stanza 0 mlkem768p256tagv2 "))
      XCTAssertEqual("-> done", lines.last!)
    }

    func testIdentity_PQ_NoLabelsExtension() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGQTXY09DTD6G9NF4GDLPJK5RKC4KHE6GJW5ZK3QT5M026WN6LKLNULCPFD57EE5WZWWKMGPUZJG2Q6Z235TZMSPLG50WQUC875N87PJ6685E57

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> done

          -> ok

          """)
      plugin.runRecipientV1()

      // Without the extension-labels command, the client doesn't accept a labels command.
      XCTAssertFalse(stream.output.contains("-> labels"))
      XCTAssertTrue(stream.output.hasPrefix("-> recipient-stanza 0 mlkem768p256tagv2 "))
    }

    func testIdentity_MixedPQAndNonPQ_Labels() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

          -> add-identity AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGQTXY09DTD6G9NF4GDLPJK5RKC4KHE6GJW5ZK3QT5M026WN6LKLNULCPFD57EE5WZWWKMGPUZJG2Q6Z235TZMSPLG50WQUC875N87PJ6685E57

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> extension-labels

          -> done

          -> ok

          -> ok

          """)
      plugin.runRecipientV1()

      // With labels support, mixing post-quantum and classic stanzas in one invocation is
      // refused (like the age reference plugin framework), rather than silently producing
      // a set that is not post-quantum.
      XCTAssertEqual(
        """
        -> error identity 1
        Y2FuJ3QgbWl4IHBvc3QtcXVhbnR1bSBhbmQgY2xhc3NpYyByZWNpcGllbnRz
        -> done

        """, stream.output)
    }

    func testIdentity_PQ_Labels_Error() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGQTXY09DTD6G9NF4GDLPJK5RKC4KHE6GJW5ZK3QT5M026WN6LKLNULCPFD57EE5WZWWKMGPUZJG2Q6Z235TZMSPLG50WQUC875N87PJ6685E57

          -> add-identity AGE-PLUGIN-INVALID-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHS2FM3SW

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> extension-labels

          -> done

          -> ok

          """)
      plugin.runRecipientV1()

      // On error, only the errors are sent; no labels.
      XCTAssertEqual(
        """
        -> error identity 1
        Q2hlY2tzdW0gZG9lc24ndCBtYXRjaA
        -> done

        """, stream.output)
    }

    func testRecipient_MLKEM768P256Tag_Labels() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-recipient age1tagpq192gcyxhj9t7jfrspm3qgvurfuafxvfgqjcy2xdr6zmqedjaxux3y7ndr9y5desly4z5agxr34p92lqgu2jkh0gga6k35jky7c4wqjp7sp3e9tzq8kply6qrg3fj60vhpcm38f3f6pyf66c38ft65t5rnehnhwj0gnfx7lqcnhs3sgfech48403jv7d4ugsjn5npsru0rdhtyx63gk6r6j0yplenq8reen5lkxzy77cmw273cpgrsd34326qydr52xate6erazhs47vus4efqjeams4vpc39x5t92aepzrcg75eu47apysrxy2lumen5mgmuqktdefxenr7zslrkyuth8cq4ggn7z29kzdfgr9jfnxt9gfp523v93r9cydu9wk6zenemy4wmrkx95kj774km7agy8jpvnf27kv464xuf767n0evt6yzsgq0sxcpl592fenvxyr8cvsyhfsyt048lweqza2quz66aksvhjctm2gv7xzj543ucyfyrf0r4y0uwqhyyqeytddkuy4tut00vsjhrqnpawvdy6mswrav52e5f69wfz8sgrzwh47utkf4ms744c2nfr0pxx0y9x9qa8jxs2ma3jwfug5zdmq6f9ssc2d6vtvjmjg0gynfn6jeyz4gnxljxyu7tzh3zss9yrj6acaxf8a0spw2r63c5eyguu8dtn2afzps9qkdxc20y5zuncmyg0v9s7w2tjla26h6fzvh7egkmfx6aas75pp6uyvv9h8wn0n327r44pdtps7mzrkp0f54assm9ez0qcr6jflel235z8zg4gywc4n6afp2ns5xvk5almfg9t2qxgmwf5r0q2flwgpc4j5cnczq5z7a40rcrs48mpqp95pypjet9xl9kvx9xtyzdn4tl458k4c5yhexzagfp2sh2s8lvmjzwlvuayq7g9pvm3tfhs3zjn3tvahrxphw40lcdgfkantrlje3ghqx5d6zchlq3tf0a9dua5w62j2cgy9xs3ewg6zjteh9pjerre7wvu5zwqmxqckvamqej0whuy4tqwwdytzms67ca8s0gwtzwykyyy8xguwgju9dqu8u9wnd3nzlyggwrygtq6ycce32q4gn68fy93rpk9qm2vm2pc0l9dwdnggerz0xfd52nzh0uqzjplqn2qzgp0k5ql9y9culhmt8gfxmkzdvt0wf50a7rjs2m682kakn3yvdxspzgpujyg3388r4t50s0nyzgkkpdg43wx8fek295e5sl28jmszgy332vugqw3373qt3f4562r23pnucef3fy90tqtv05mzu3y0jxz0cxyd793ya2k2qfmc3seu4avvptvcuq3p9wt82cwjds59w2pspx2dzdmwyuary99wyyxv6pan3s30pufs8c52kq8guslfauc2qppyzjf50wvqzyrj6frl3gkxrgqdw9u2lmnhjsyjzmmwxme3kr4mqnzqtqecwzfpjp3hsp0khfrerfu4u3ytdv9u7rhadey3adhxsx48mm30pekt28k836lkpm9du98ykka2ng2gyg3m6fg27mg4cf9tzwwkfw24xk0crp7wrqfkwz6gjhzkq2u0d5e5qsx9ygpws3jshy0ssw9xtrnrxgtmwv6g5prwk809s3d664m2uvur0rc0nyqek6ug77ext9lkfjpqv5gfqcfv2ckzt8qdduc25pg334s3efgqz8ec7vj39nfevrpk4d9f0w4y722tfjwuqhz7cpaz7ezaylqhs2swhs6vsa6a92fuwzpavryz9fpcn992cd34yng32fsjj8zh397k3qhzg9vfpcc4qr56gnnyz95g4ynzc6f8878m5yqa8d9uqguzcr74lmraamz4jhy06vt4s32axkeqdhtensy8my83jjpu2zlgzrm0uzu7uwwf6caftd6mvehrg2ttupzjxttjnakj39ygt467wqrt0tglqf26ll78ut7lwyunqg5xslqyvs5n27ghncsg3u8h

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> extension-labels

          -> done

          -> ok

          -> ok

          """)
      plugin.runRecipientV1()

      // Hybrid tag recipients are post-quantum, like identities with an ML-KEM-768 key.
      let lines = stream.output.split(whereSeparator: \.isNewline)
      XCTAssertEqual("-> labels postquantum", lines[0])
      XCTAssertTrue(lines[1].hasPrefix("-> recipient-stanza 0 mlkem768p256tagv2 "))
      XCTAssertEqual("-> done", lines.last!)
    }

    func testRecipient_P256Tag_Labels() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-recipient age1tag1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lwksa782

          -> add-recipient age1tagpq192gcyxhj9t7jfrspm3qgvurfuafxvfgqjcy2xdr6zmqedjaxux3y7ndr9y5desly4z5agxr34p92lqgu2jkh0gga6k35jky7c4wqjp7sp3e9tzq8kply6qrg3fj60vhpcm38f3f6pyf66c38ft65t5rnehnhwj0gnfx7lqcnhs3sgfech48403jv7d4ugsjn5npsru0rdhtyx63gk6r6j0yplenq8reen5lkxzy77cmw273cpgrsd34326qydr52xate6erazhs47vus4efqjeams4vpc39x5t92aepzrcg75eu47apysrxy2lumen5mgmuqktdefxenr7zslrkyuth8cq4ggn7z29kzdfgr9jfnxt9gfp523v93r9cydu9wk6zenemy4wmrkx95kj774km7agy8jpvnf27kv464xuf767n0evt6yzsgq0sxcpl592fenvxyr8cvsyhfsyt048lweqza2quz66aksvhjctm2gv7xzj543ucyfyrf0r4y0uwqhyyqeytddkuy4tut00vsjhrqnpawvdy6mswrav52e5f69wfz8sgrzwh47utkf4ms744c2nfr0pxx0y9x9qa8jxs2ma3jwfug5zdmq6f9ssc2d6vtvjmjg0gynfn6jeyz4gnxljxyu7tzh3zss9yrj6acaxf8a0spw2r63c5eyguu8dtn2afzps9qkdxc20y5zuncmyg0v9s7w2tjla26h6fzvh7egkmfx6aas75pp6uyvv9h8wn0n327r44pdtps7mzrkp0f54assm9ez0qcr6jflel235z8zg4gywc4n6afp2ns5xvk5almfg9t2qxgmwf5r0q2flwgpc4j5cnczq5z7a40rcrs48mpqp95pypjet9xl9kvx9xtyzdn4tl458k4c5yhexzagfp2sh2s8lvmjzwlvuayq7g9pvm3tfhs3zjn3tvahrxphw40lcdgfkantrlje3ghqx5d6zchlq3tf0a9dua5w62j2cgy9xs3ewg6zjteh9pjerre7wvu5zwqmxqckvamqej0whuy4tqwwdytzms67ca8s0gwtzwykyyy8xguwgju9dqu8u9wnd3nzlyggwrygtq6ycce32q4gn68fy93rpk9qm2vm2pc0l9dwdnggerz0xfd52nzh0uqzjplqn2qzgp0k5ql9y9culhmt8gfxmkzdvt0wf50a7rjs2m682kakn3yvdxspzgpujyg3388r4t50s0nyzgkkpdg43wx8fek295e5sl28jmszgy332vugqw3373qt3f4562r23pnucef3fy90tqtv05mzu3y0jxz0cxyd793ya2k2qfmc3seu4avvptvcuq3p9wt82cwjds59w2pspx2dzdmwyuary99wyyxv6pan3s30pufs8c52kq8guslfauc2qppyzjf50wvqzyrj6frl3gkxrgqdw9u2lmnhjsyjzmmwxme3kr4mqnzqtqecwzfpjp3hsp0khfrerfu4u3ytdv9u7rhadey3adhxsx48mm30pekt28k836lkpm9du98ykka2ng2gyg3m6fg27mg4cf9tzwwkfw24xk0crp7wrqfkwz6gjhzkq2u0d5e5qsx9ygpws3jshy0ssw9xtrnrxgtmwv6g5prwk809s3d664m2uvur0rc0nyqek6ug77ext9lkfjpqv5gfqcfv2ckzt8qdduc25pg334s3efgqz8ec7vj39nfevrpk4d9f0w4y722tfjwuqhz7cpaz7ezaylqhs2swhs6vsa6a92fuwzpavryz9fpcn992cd34yng32fsjj8zh397k3qhzg9vfpcc4qr56gnnyz95g4ynzc6f8878m5yqa8d9uqguzcr74lmraamz4jhy06vt4s32axkeqdhtensy8my83jjpu2zlgzrm0uzu7uwwf6caftd6mvehrg2ttupzjxttjnakj39ygt467wqrt0tglqf26ll78ut7lwyunqg5xslqyvs5n27ghncsg3u8h

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> extension-labels

          -> done

          -> ok

          -> ok

          """)
      plugin.runRecipientV1()

      // A classic tag recipient alongside a hybrid one is refused; the first recipient
      // (classic) sets the expectation, so the hybrid one is reported.
      XCTAssertEqual(
        """
        -> error recipient 1
        Y2FuJ3QgbWl4IHBvc3QtcXVhbnR1bSBhbmQgY2xhc3NpYyByZWNpcGllbnRz
        -> done

        """, stream.output)
    }

    func testRecipientAndIdentity_MixedPQAndNonPQ_Labels() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)

      stream.add(
        input:
          """
          -> add-recipient age1tagpq192gcyxhj9t7jfrspm3qgvurfuafxvfgqjcy2xdr6zmqedjaxux3y7ndr9y5desly4z5agxr34p92lqgu2jkh0gga6k35jky7c4wqjp7sp3e9tzq8kply6qrg3fj60vhpcm38f3f6pyf66c38ft65t5rnehnhwj0gnfx7lqcnhs3sgfech48403jv7d4ugsjn5npsru0rdhtyx63gk6r6j0yplenq8reen5lkxzy77cmw273cpgrsd34326qydr52xate6erazhs47vus4efqjeams4vpc39x5t92aepzrcg75eu47apysrxy2lumen5mgmuqktdefxenr7zslrkyuth8cq4ggn7z29kzdfgr9jfnxt9gfp523v93r9cydu9wk6zenemy4wmrkx95kj774km7agy8jpvnf27kv464xuf767n0evt6yzsgq0sxcpl592fenvxyr8cvsyhfsyt048lweqza2quz66aksvhjctm2gv7xzj543ucyfyrf0r4y0uwqhyyqeytddkuy4tut00vsjhrqnpawvdy6mswrav52e5f69wfz8sgrzwh47utkf4ms744c2nfr0pxx0y9x9qa8jxs2ma3jwfug5zdmq6f9ssc2d6vtvjmjg0gynfn6jeyz4gnxljxyu7tzh3zss9yrj6acaxf8a0spw2r63c5eyguu8dtn2afzps9qkdxc20y5zuncmyg0v9s7w2tjla26h6fzvh7egkmfx6aas75pp6uyvv9h8wn0n327r44pdtps7mzrkp0f54assm9ez0qcr6jflel235z8zg4gywc4n6afp2ns5xvk5almfg9t2qxgmwf5r0q2flwgpc4j5cnczq5z7a40rcrs48mpqp95pypjet9xl9kvx9xtyzdn4tl458k4c5yhexzagfp2sh2s8lvmjzwlvuayq7g9pvm3tfhs3zjn3tvahrxphw40lcdgfkantrlje3ghqx5d6zchlq3tf0a9dua5w62j2cgy9xs3ewg6zjteh9pjerre7wvu5zwqmxqckvamqej0whuy4tqwwdytzms67ca8s0gwtzwykyyy8xguwgju9dqu8u9wnd3nzlyggwrygtq6ycce32q4gn68fy93rpk9qm2vm2pc0l9dwdnggerz0xfd52nzh0uqzjplqn2qzgp0k5ql9y9culhmt8gfxmkzdvt0wf50a7rjs2m682kakn3yvdxspzgpujyg3388r4t50s0nyzgkkpdg43wx8fek295e5sl28jmszgy332vugqw3373qt3f4562r23pnucef3fy90tqtv05mzu3y0jxz0cxyd793ya2k2qfmc3seu4avvptvcuq3p9wt82cwjds59w2pspx2dzdmwyuary99wyyxv6pan3s30pufs8c52kq8guslfauc2qppyzjf50wvqzyrj6frl3gkxrgqdw9u2lmnhjsyjzmmwxme3kr4mqnzqtqecwzfpjp3hsp0khfrerfu4u3ytdv9u7rhadey3adhxsx48mm30pekt28k836lkpm9du98ykka2ng2gyg3m6fg27mg4cf9tzwwkfw24xk0crp7wrqfkwz6gjhzkq2u0d5e5qsx9ygpws3jshy0ssw9xtrnrxgtmwv6g5prwk809s3d664m2uvur0rc0nyqek6ug77ext9lkfjpqv5gfqcfv2ckzt8qdduc25pg334s3efgqz8ec7vj39nfevrpk4d9f0w4y722tfjwuqhz7cpaz7ezaylqhs2swhs6vsa6a92fuwzpavryz9fpcn992cd34yng32fsjj8zh397k3qhzg9vfpcc4qr56gnnyz95g4ynzc6f8878m5yqa8d9uqguzcr74lmraamz4jhy06vt4s32axkeqdhtensy8my83jjpu2zlgzrm0uzu7uwwf6caftd6mvehrg2ttupzjxttjnakj39ygt467wqrt0tglqf26ll78ut7lwyunqg5xslqyvs5n27ghncsg3u8h

          -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

          -> wrap-file-key
          AAAAAAAAAAAAAAAAAAAAAQ
          -> extension-labels

          -> done

          -> ok

          """)
      plugin.runRecipientV1()

      // The first key (a PQ recipient) sets the expectation; the classic identity is rejected.
      XCTAssertEqual(
        """
        -> error identity 0
        Y2FuJ3QgbWl4IHBvc3QtcXVhbnR1bSBhbmQgY2xhc3NpYyByZWNpcGllbnRz
        -> done

        """, stream.output)
    }
  #endif

  func testMultipleRecipients() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-recipient age1se1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lw6hta9l

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> add-recipient age1se1q0mm28s88km3d8fvwve26xg4tt26cqamhxm79g9xvmw0f2erawj752upj6l

        -> done

        -> ok

        -> ok

        """)
    plugin.runRecipientV1()

    XCTAssertEqual(
      """
      -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
      SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
      -> recipient-stanza 0 piv-p256 1mgwOA A1x2nUpw2wo/7z0JR5puskK6NuvW5XkQBwkun/T3WC80
      9NGkkBZykDMgw6dndbbjnn7DQBalVV4sVIurWku030Y
      -> done

      """, stream.output)
  }

  func testMultipleRecipientsMultipleKeys() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-recipient age1se1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lw6hta9l

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAg
        -> add-recipient age1se1q0mm28s88km3d8fvwve26xg4tt26cqamhxm79g9xvmw0f2erawj752upj6l

        -> done

        -> ok

        -> ok

        -> ok

        -> ok

        """)
    plugin.runRecipientV1()

    XCTAssertEqual(
      """
      -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
      SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
      -> recipient-stanza 0 piv-p256 1mgwOA A1x2nUpw2wo/7z0JR5puskK6NuvW5XkQBwkun/T3WC80
      9NGkkBZykDMgw6dndbbjnn7DQBalVV4sVIurWku030Y
      -> recipient-stanza 1 piv-p256 14yi6A AvEp8Oz0cMnXhpXnWM6cwer4nEDHus/AvNp3kYnUH0Qs
      L3ig8s2AqjusH/0lW6ZueSEYhpeV2ofrQpaKP06WI9g
      -> recipient-stanza 1 piv-p256 1mgwOA AoIMpSYaKzGl5IBFaM9AFJXmrseGzTzcQjS9R4kRcjRi
      vm8flaP+4W08S6LwFENwnEKLlpzZ5YqZ3NdpKFo7Vg8
      -> done

      """, stream.output)
  }

  func testRecipientError() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-recipient age1se1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lw6hta9l

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> add-recipient age1invalid1q0mm28s88km3d8fvwve26xg4tt26cqamhxm79g9xvmw0f2erawj75hkckfk

        -> done

        -> ok

        """)
    plugin.runRecipientV1()

    XCTAssertEqual(
      """
      -> error recipient 1
      Q2hlY2tzdW0gZG9lc24ndCBtYXRjaA
      -> done

      """, stream.output)
  }

  func testIdentityError() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> add-identity AGE-PLUGIN-INVALID-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHS2FM3SW

        -> done

        -> ok

        """)
    plugin.runRecipientV1()

    XCTAssertEqual(
      """
      -> error identity 1
      Q2hlY2tzdW0gZG9lc24ndCBtYXRjaA
      -> done

      """, stream.output)
  }

  func testInvalidRecipientHRP() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-recipient age1vld7p2khw44ds8t00vcfmjdf35zxqvn2trjccd35h4s22faj94vsjhn620

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> done

        -> ok

        """)
    plugin.runRecipientV1()

    XCTAssertEqual(
      """
      -> error recipient 0
      dW5rbm93biBIUlA6IGFnZQ
      -> done

      """, stream.output)
  }

  // func testFailingCryptoOperations() throws {
  //   let plugin = Plugin(crypto: crypto, stream: stream)

  //   stream.add(
  //     input:
  //       """
  //       -> add-recipient age1se1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lw6hta9l

  //       -> wrap-file-key
  //       AAAAAAAAAAAAAAAAAAAAAQ
  //       -> done

  //       -> ok

  //       """)
  //   crypto.failingOperations = true
  //   plugin.runRecipientV1()

  //   XCTAssertEqual(
  //     """
  //     -> error internal
  //     ZHVtbXkgZXJyb3I
  //     -> done

  //     """, stream.output)
  // }

  func testUnknownStanzaTypes() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-recipient age1se1qf0l9gks6x65ha077wq3w3u8fy02tpg3cd9w5j0jlgpfgqkcut2lw6hta9l

        -> unknown-stanza 1 2 3

        -> wrap-file-key
        AAAAAAAAAAAAAAAAAAAAAQ
        -> anotherunknownstanza
        AAAAAAAAAAAAAAAAAAAAAQ
        -> done

        -> ok

        """)
    plugin.runRecipientV1()

    XCTAssertEqual(
      """
      -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
      SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
      -> done

      """, stream.output)
  }
}

final class IdentityV1Tests: XCTestCase {
  var stream = MemoryStream()
  var crypto = DummyCrypto()

  override func setUp() {
    stream = MemoryStream()
    crypto = DummyCrypto()
  }

  func testNothing() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(input: "-> done\n")
    plugin.runIdentityV1()
    XCTAssertEqual("-> done\n", stream.output)
  }

  func testRecipientStanza() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> file-key 0
      AAAAAAAAAAAAAAAAAAAAAQ
      -> done

      """, stream.output)
  }

  func testRecipientStanza_P256Tag() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 p256tag NDTf9g BD7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7aUSkQuuvOANb1o+BKtf/4/F++4nJgRQ0PgIyFJq8i88
        14bmQarAgrOM0M27KRHYp9RzNYlcv3pJgRm9sTCB08c
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> file-key 0
      AAAAAAAAAAAAAAAAAAAAAQ
      -> done

      """, stream.output)
  }

  // Stanzas generated by age 1.4.0
  func testRecipientStanza_P256TagV2() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 p256tagv2 vFa9lA BGx/xD92dCSXrtm3qEw1e8FKm+4e9zWZLlL5uW1CruuhV3J897PNWOvpJ1FDWEeY6VYtgv8GS1Sl/79r71FGUQY
        uXKAlGNO9JsEregaMNsGVX/lfi4/W2DZ/d9KQd/6JVo
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> file-key 0
      IPcbQn37yqBz+jrlfmDgIg
      -> done

      """, stream.output)
  }

  func testRecipientStanza_P256TagV2_LegacyType() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 p256tag vFa9lA BGx/xD92dCSXrtm3qEw1e8FKm+4e9zWZLlL5uW1CruuhV3J897PNWOvpJ1FDWEeY6VYtgv8GS1Sl/79r71FGUQY
        uXKAlGNO9JsEregaMNsGVX/lfi4/W2DZ/d9KQd/6JVo
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> done

      """, stream.output)
  }

  func testRecipientStanza_P256TagV2_OtherIdentity() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG

        -> recipient-stanza 0 p256tagv2 vFa9lA BGx/xD92dCSXrtm3qEw1e8FKm+4e9zWZLlL5uW1CruuhV3J897PNWOvpJ1FDWEeY6VYtgv8GS1Sl/79r71FGUQY
        uXKAlGNO9JsEregaMNsGVX/lfi4/W2DZ/d9KQd/6JVo
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> done

      """, stream.output)
  }

  func testRecipientStanza_P256TagV2_InvalidShare() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 p256tagv2 vFa9lA Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        uXKAlGNO9JsEregaMNsGVX/lfi4/W2DZ/d9KQd/6JVo
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error stanza 0
      aW52YWxpZCBzaGFyZQ
      -> done

      """, stream.output)
  }

  #if compiler(>=6.2)
    // Stanza generated by age 1.4.0
    func testRecipientStanza_MLKEM768P256TagV2() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)
      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGQTXY09DTD6G9NF4GDLPJK5RKC4KHE6GJW5ZK3QT5M026WN6LKLNULCPFD57EE5WZWWKMGPUZJG2Q6Z235TZMSPLG50WQUC875N87PJ6685E57

          -> recipient-stanza 0 mlkem768p256tagv2 NQViJw 7AjNVD0NvQc+0o9sknyDimO+24uSICnMADfTnOCS36md5PX+c6b9Wgiy1/u7Q82B5cWga1jTRo2oPXrm3tspQUZAS1gtyynVdP9RePg/Lz7ShoA9LSL91eRA7mw7B32bP9C+a+hVhFqdD+romqNgTeX4qLLPy7MiaohGRy7iJ1MpEfCBiez0K/tArpRU0c9LVIz5aKi4QXRTXYBjtzGRO2Ms1QCKFSNt+PiWSq6KmqNrXpexNoIMGQjgW2+FzW86bsH7A9LoPNbFsxLGOFZCBwiFYdRhllmVyZ2UtofWNvEc3arS2FRN6as9dVFjXK3g08v9bIfDrzWhrLvEFc1Vli70OWU1/yW/dKi09zJ3GbnZBQUE5A74RJkSydcWoiOZl5d7HmQBWHMiKwwVtmHN0de4vkxmJBzF3CsW7oyMaWybuj0J0OuTuEVggNItoU8M2knXSjARdqrglbT/f2bnA9P7saUUV9hqU3YAXie74zI1g3nenVpHgfVQQ47/M3eHC3eGfjyKT0zKdK2+PasKaekwMmgEDwBDuXXel3nrEuLr47nDnisydMirg4A/sVF9McSIDtEbZ9PRzc0NoLVA8pxtTL+IEnS+S/cSY5Y5ST1lj0EDIhhOje1yFn4Wj+Br3UbP5dGQjjzSUPZ43gtiM5CFoLz6UjaDsjyvXUjStAZNNut2ardIaetdPCkOI/PMAnDNWryn6ObvwXtNYsgPUqtZBnEO+pRxAEo5L9uYruBy0HRYToDxmdZtm9BBx6Cdop+COO67MQrqGysSk2MhFMaR7W7UE8CSkJm/S/ygLbgMnEMzOy8ovsvFC3Q8vl19usBL7SKMhWPyhp2FMUABYrwhSc3GO4Dqm71b03h2Ky5IQroEJ3KNsGibocmbB7x8D0F1xyuzHpoT3YdsdqbTD8Itnhqoc/FJr6ZoQHlBRWFcbtWttVsg6iEnxsFfHIfFROHPlWJtvd6tx0G2bPiS6n8AQSLLGErUV8YLOWBgTmRCZW5+IYXv7QJCx/IqWTJldi+1M2vbBMyBYGzbxY7LwnYWxNLCaaO9fO9VLuXhn1sqUf2+1VSMF7ey97p98cJWXst0Mp4DGPfdKGxpwQ3F08hOU1nXVfZ3smiFkbNxcEIdhaMWKbSF5HlH6sK5TBiK0KFBocm2CXuhjA09yzXt3l3t2MxZv0ov/n/I+MtBSTVzorZrN37E1Z74RdSMIZRpRKe7rhBO3wraYl5zPUNo+HHEZjwR/6NPFlzGE/yF6jgm2ElVluAOM4Qr3ws1e4VmLYMRsBi007fiMBaAUA/GHy/Oh7BE2WUyLTlEUADdYKKrTpXVh432UWvQS9W2eAxu9s6IEfgGANZgCtsQGal05U82Mhcx2H0dFhQVCWlMC6HoS5sjFLD6UMGF57qTBR4MMemvFc7PtfHMf2HipHHQ8oQsJdLe15n/+GZcVTiJrwIEt8R2SB7aEJlnFAGJ4rv8jR32GrKkCalxoPILUmEh7QzafsUX6adJGLTWzjYW587qPMIQYwCsiCrVQvK1CM3dUQ
          h4y+2VjBFDaCMMMVg73dvYE4APHvEDQD4ZwFbPBeQIM
          -> done

          -> ok

          """)
      plugin.runIdentityV1()

      XCTAssertEqual(
        """
        -> file-key 0
        3vXxz8zSKR+w85uidVAZRA
        -> done

        """, stream.output)
    }

    func testRecipientStanza_MLKEM768P256TagV2_MissingPQ() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)
      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG

          -> recipient-stanza 0 mlkem768p256tagv2 NQViJw 7AjNVD0NvQc+0o9sknyDimO+24uSICnMADfTnOCS36md5PX+c6b9Wgiy1/u7Q82B5cWga1jTRo2oPXrm3tspQUZAS1gtyynVdP9RePg/Lz7ShoA9LSL91eRA7mw7B32bP9C+a+hVhFqdD+romqNgTeX4qLLPy7MiaohGRy7iJ1MpEfCBiez0K/tArpRU0c9LVIz5aKi4QXRTXYBjtzGRO2Ms1QCKFSNt+PiWSq6KmqNrXpexNoIMGQjgW2+FzW86bsH7A9LoPNbFsxLGOFZCBwiFYdRhllmVyZ2UtofWNvEc3arS2FRN6as9dVFjXK3g08v9bIfDrzWhrLvEFc1Vli70OWU1/yW/dKi09zJ3GbnZBQUE5A74RJkSydcWoiOZl5d7HmQBWHMiKwwVtmHN0de4vkxmJBzF3CsW7oyMaWybuj0J0OuTuEVggNItoU8M2knXSjARdqrglbT/f2bnA9P7saUUV9hqU3YAXie74zI1g3nenVpHgfVQQ47/M3eHC3eGfjyKT0zKdK2+PasKaekwMmgEDwBDuXXel3nrEuLr47nDnisydMirg4A/sVF9McSIDtEbZ9PRzc0NoLVA8pxtTL+IEnS+S/cSY5Y5ST1lj0EDIhhOje1yFn4Wj+Br3UbP5dGQjjzSUPZ43gtiM5CFoLz6UjaDsjyvXUjStAZNNut2ardIaetdPCkOI/PMAnDNWryn6ObvwXtNYsgPUqtZBnEO+pRxAEo5L9uYruBy0HRYToDxmdZtm9BBx6Cdop+COO67MQrqGysSk2MhFMaR7W7UE8CSkJm/S/ygLbgMnEMzOy8ovsvFC3Q8vl19usBL7SKMhWPyhp2FMUABYrwhSc3GO4Dqm71b03h2Ky5IQroEJ3KNsGibocmbB7x8D0F1xyuzHpoT3YdsdqbTD8Itnhqoc/FJr6ZoQHlBRWFcbtWttVsg6iEnxsFfHIfFROHPlWJtvd6tx0G2bPiS6n8AQSLLGErUV8YLOWBgTmRCZW5+IYXv7QJCx/IqWTJldi+1M2vbBMyBYGzbxY7LwnYWxNLCaaO9fO9VLuXhn1sqUf2+1VSMF7ey97p98cJWXst0Mp4DGPfdKGxpwQ3F08hOU1nXVfZ3smiFkbNxcEIdhaMWKbSF5HlH6sK5TBiK0KFBocm2CXuhjA09yzXt3l3t2MxZv0ov/n/I+MtBSTVzorZrN37E1Z74RdSMIZRpRKe7rhBO3wraYl5zPUNo+HHEZjwR/6NPFlzGE/yF6jgm2ElVluAOM4Qr3ws1e4VmLYMRsBi007fiMBaAUA/GHy/Oh7BE2WUyLTlEUADdYKKrTpXVh432UWvQS9W2eAxu9s6IEfgGANZgCtsQGal05U82Mhcx2H0dFhQVCWlMC6HoS5sjFLD6UMGF57qTBR4MMemvFc7PtfHMf2HipHHQ8oQsJdLe15n/+GZcVTiJrwIEt8R2SB7aEJlnFAGJ4rv8jR32GrKkCalxoPILUmEh7QzafsUX6adJGLTWzjYW587qPMIQYwCsiCrVQvK1CM3dUQ
          h4y+2VjBFDaCMMMVg73dvYE4APHvEDQD4ZwFbPBeQIM
          -> done

          -> ok

          """)
      plugin.runIdentityV1()

      XCTAssertEqual(
        """
        -> done

        """, stream.output)
    }

    func testRecipientStanza_MLKEM768P256Tag() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)
      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-1QQSRWEV3HTW9M4Z8WJTC5C4GPTYD5Q5CFYCMHF0P8SZCQ6EVK4AKYDQQGQTXY09DTD6G9NF4GDLPJK5RKC4KHE6GJW5ZK3QT5M026WN6LKLNULCPFD57EE5WZWWKMGPUZJG2Q6Z235TZMSPLG50WQUC875N87PJ6685E57

          -> recipient-stanza 0 mlkem768p256tag KyeQyw B9jOe+qOs9lFS/PG+u5sjGh8aLrUw4YnXhTgB0Z4QyAbRxeP87+0Ceq7dvVlB11lXu6/GgobbKOuMMydWtjAW0/IhKoGXK+iFMOYCt4jneDe11Jn3FYETp873tk4YVgA0sn7+iw5T2EFOvGXydZuW4qsOVIC/Q14r5DaxzrH7K+4jrM5ylD+IEPDZxXNBLmzOq33dZYVpDAoCU0/cuXXs2Mm4qOWGeFIGEeaDNpfS4Ux+w16hrfMVn6ko33S9wQ6mZCkkZ8ibk8qXLC29acUFKv78DNWzPOOwnKcSJMOrTXLjETKRclcLixZKfYlNxEjfmtiYH6BVlhMIba15Sw1/EB6ZlOAaUeYXQ+N/IoscLTxywqyUv1p8P1ZVRLq8+6ZEWe0unGqeLa1JHAuX4sPo3SPNhP7PZXa0CCW8d6YBJ6NTML6syHqS9yTcsJiL+SgnuPHBVj4ZaDwynuuelVFE8UkM1sSNteL6kCx+iAz9e3uFTtpgly824vJz6Gjsekc7RydU0jjMQGKcHiGA/2DhU4eDC+iXM/yMT80ovheRviP7i49Vco5Z7v7eTbyK0kjJEeCW+TUUQpPZrMpVwJLhDhENdFxYQLz0QnBn0L2F+QQ2Il6Nyo9qizj7q+V8jNGs2j+/3HCgOPBbcIu99hRKHrhuIBnuoby5t+FmgiRUUJ1boEIA2DlvtRqsZtZxRuvhEfz+H9+WNrFXYvf1JkzyNJwwnkwLQU6aYII7Z3BXbkoMfJo84X0FMpNFjTzHk7ObwMpnXEB6Jz+pr+MUWKDIrgvaa3cdz8g38QVROMsK1MguIpyF2nzH9opWrOvbzS+XYNQU8o2Pl1GyJAPTVKR/D8nH+dVQXTMD+CgpSl278W3aLQFUeiKB4HT5BVCvFmw1JtLzwlWTRRInyCDTRdEui1e00e6Kwc4QJN38eBAgvYp4Nisib3UChSjUGKgS4HA8CgkiHO/mYerPOnK8YWgl158daU4mM3nXgTwEhrVKK78tP/P7zFehwMv3nOZvixuz3P4yG1lzlVIsM3Ti9gHnfVi0XqewqSuTacb8cKTEHdX/Xw4yxIoTTn3mt4qX90gJCVyyPqU18QFZ+LF7WBggLP2bFqOmuOpNFhb/5sNAuslHT9HmJxZpOvcyOdO1SMize7ZdanTj0cvLK+jczqg9uLSgb95eULkliA55Lr6RVxmtjZ/aqNcpmXygxxfaKOQXTA3u6OkwBnKbXzFcoaXFkCR+Jvke/z8c5mN2dp7OaFgZNG8gRXAdIbZeBDcMdQ+knwi+dcMNVMn3zBqecXoS69n6Y5in+/C7Pkck9g8UqAJXFAv3hMAlz+YuIOdBJtiUajgsZeV2mkTzhkqbRWhesXL1JgNJcFYQQocAE0l3A3vQAEdeyuRtt7OF2gCBV44viB1MB+NivexducLiT9eFzbypYASFh1yuCicxItPymgEPsh4ykHihfQIe38Fz3HOTrHUrbrbM3GhS18CKRlrlPtpRKRC6684A1vWj4Eq1//j8X77icmBFDQ+AjIUmryLzw
          cEMMgOZ8EWj7cnVQLFSh7lb4crWG75kTmC7ts70W9mY
          -> done

          -> ok

          """)
      plugin.runIdentityV1()

      XCTAssertEqual(
        """
        -> file-key 0
        AAAAAAAAAAAAAAAAAAAAAQ
        -> done

        """, stream.output)
    }

    func testRecipientStanza_MLKEM768P256Tag_MissingPQ() throws {
      let plugin = Plugin(crypto: crypto, stream: stream)
      stream.add(
        input:
          """
          -> add-identity AGE-PLUGIN-SE-1XAJERWKUTH2YWAYH3F32SZKGMGPFSJF3HWJ7Z0Q9SP4JEDTMVG6Q6JD2VG

          -> recipient-stanza 0 mlkem768p256tag KyeQyw B9jOe+qOs9lFS/PG+u5sjGh8aLrUw4YnXhTgB0Z4QyAbRxeP87+0Ceq7dvVlB11lXu6/GgobbKOuMMydWtjAW0/IhKoGXK+iFMOYCt4jneDe11Jn3FYETp873tk4YVgA0sn7+iw5T2EFOvGXydZuW4qsOVIC/Q14r5DaxzrH7K+4jrM5ylD+IEPDZxXNBLmzOq33dZYVpDAoCU0/cuXXs2Mm4qOWGeFIGEeaDNpfS4Ux+w16hrfMVn6ko33S9wQ6mZCkkZ8ibk8qXLC29acUFKv78DNWzPOOwnKcSJMOrTXLjETKRclcLixZKfYlNxEjfmtiYH6BVlhMIba15Sw1/EB6ZlOAaUeYXQ+N/IoscLTxywqyUv1p8P1ZVRLq8+6ZEWe0unGqeLa1JHAuX4sPo3SPNhP7PZXa0CCW8d6YBJ6NTML6syHqS9yTcsJiL+SgnuPHBVj4ZaDwynuuelVFE8UkM1sSNteL6kCx+iAz9e3uFTtpgly824vJz6Gjsekc7RydU0jjMQGKcHiGA/2DhU4eDC+iXM/yMT80ovheRviP7i49Vco5Z7v7eTbyK0kjJEeCW+TUUQpPZrMpVwJLhDhENdFxYQLz0QnBn0L2F+QQ2Il6Nyo9qizj7q+V8jNGs2j+/3HCgOPBbcIu99hRKHrhuIBnuoby5t+FmgiRUUJ1boEIA2DlvtRqsZtZxRuvhEfz+H9+WNrFXYvf1JkzyNJwwnkwLQU6aYII7Z3BXbkoMfJo84X0FMpNFjTzHk7ObwMpnXEB6Jz+pr+MUWKDIrgvaa3cdz8g38QVROMsK1MguIpyF2nzH9opWrOvbzS+XYNQU8o2Pl1GyJAPTVKR/D8nH+dVQXTMD+CgpSl278W3aLQFUeiKB4HT5BVCvFmw1JtLzwlWTRRInyCDTRdEui1e00e6Kwc4QJN38eBAgvYp4Nisib3UChSjUGKgS4HA8CgkiHO/mYerPOnK8YWgl158daU4mM3nXgTwEhrVKK78tP/P7zFehwMv3nOZvixuz3P4yG1lzlVIsM3Ti9gHnfVi0XqewqSuTacb8cKTEHdX/Xw4yxIoTTn3mt4qX90gJCVyyPqU18QFZ+LF7WBggLP2bFqOmuOpNFhb/5sNAuslHT9HmJxZpOvcyOdO1SMize7ZdanTj0cvLK+jczqg9uLSgb95eULkliA55Lr6RVxmtjZ/aqNcpmXygxxfaKOQXTA3u6OkwBnKbXzFcoaXFkCR+Jvke/z8c5mN2dp7OaFgZNG8gRXAdIbZeBDcMdQ+knwi+dcMNVMn3zBqecXoS69n6Y5in+/C7Pkck9g8UqAJXFAv3hMAlz+YuIOdBJtiUajgsZeV2mkTzhkqbRWhesXL1JgNJcFYQQocAE0l3A3vQAEdeyuRtt7OF2gCBV44viB1MB+NivexducLiT9eFzbypYASFh1yuCicxItPymgEPsh4ykHihfQIe38Fz3HOTrHUrbrbM3GhS18CKRlrlPtpRKRC6684A1vWj4Eq1//j8X77icmBFDQ+AjIUmryLzw
          cEMMgOZ8EWj7cnVQLFSh7lb4crWG75kTmC7ts70W9mY
          -> done

          -> ok

          """)
      plugin.runIdentityV1()

      XCTAssertEqual(
        """
        -> msg
        bWlzc2luZyBwb3N0LXF1YW50dW0ga2V5IHN1cHBvcnQ
        -> done

        """, stream.output)
    }
  #endif

  func testRecipientStanzaMultipleFiles() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> recipient-stanza 1 piv-p256 14yi6A AvEp8Oz0cMnXhpXnWM6cwer4nEDHus/AvNp3kYnUH0Qs
        L3ig8s2AqjusH/0lW6ZueSEYhpeV2ofrQpaKP06WI9g
        -> done

        -> ok

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> file-key 0
      AAAAAAAAAAAAAAAAAAAAAQ
      -> file-key 1
      AAAAAAAAAAAAAAAAAAAAAg
      -> done

      """, stream.output)
  }

  func testRecipientStanzaMultipleFilesMultipleIdentities() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> add-identity AGE-PLUGIN-SE-1JQDEPT8UN77Z4Q2UNERWRQRY4RG3RK6DV7YG0R562HKY2TDQCNWSREKAW7

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> recipient-stanza 0 piv-p256 1mgwOA A1x2nUpw2wo/7z0JR5puskK6NuvW5XkQBwkun/T3WC80
        9NGkkBZykDMgw6dndbbjnn7DQBalVV4sVIurWku030Y
        -> recipient-stanza 1 piv-p256 14yi6A AvEp8Oz0cMnXhpXnWM6cwer4nEDHus/AvNp3kYnUH0Qs
        L3ig8s2AqjusH/0lW6ZueSEYhpeV2ofrQpaKP06WI9g
        -> recipient-stanza 1 piv-p256 1mgwOA AoIMpSYaKzGl5IBFaM9AFJXmrseGzTzcQjS9R4kRcjRi
        vm8flaP+4W08S6LwFENwnEKLlpzZ5YqZ3NdpKFo7Vg8
        -> done

        -> ok

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> file-key 0
      AAAAAAAAAAAAAAAAAAAAAQ
      -> file-key 1
      AAAAAAAAAAAAAAAAAAAAAg
      -> done

      """, stream.output)
  }

  func testRecipientStanzaMultipleStanzasMissingIdentity() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-1JQDEPT8UN77Z4Q2UNERWRQRY4RG3RK6DV7YG0R562HKY2TDQCNWSREKAW7

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> recipient-stanza 0 piv-p256 1mgwOA A1x2nUpw2wo/7z0JR5puskK6NuvW5XkQBwkun/T3WC80
        9NGkkBZykDMgw6dndbbjnn7DQBalVV4sVIurWku030Y
        -> done

        -> ok

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> file-key 0
      AAAAAAAAAAAAAAAAAAAAAQ
      -> done

      """, stream.output)
  }

  func testRecipientStanza_UnknownType() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 X25519 A1x2nUpw2wo/7z0JR5puskK6NuvW5XkQBwkun/T3WC80
        9NGkkBZykDMgw6dndbbjnn7DQBalVV4sVIurWku030Y
        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> file-key 0
      AAAAAAAAAAAAAAAAAAAAAQ
      -> done

      """, stream.output)
  }

  func testIdentityError() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> add-identity AGE-PLUGIN-INVALID-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHS2FM3SW

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> done

        -> ok

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error identity 1
      Q2hlY2tzdW0gZG9lc24ndCBtYXRjaA
      -> done

      """, stream.output)
  }

  func testUnknownIdentityHRP() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> add-identity AGE-SECRET-KEY-1MCFVWZK6PK625PWMWVYPZDQM4N7AS3VA754JHCC60ZT7WJ79TQQSQDYVGF

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> done

        -> ok

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error identity 1
      dW5rbm93biBIUlA6IEFHRS1TRUNSRVQtS0VZLQ
      -> done

      """, stream.output)
  }

  func testRecipientStanzaMultipleFilesStructurallyInvalidFile() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> add-identity AGE-PLUGIN-SE-1JQDEPT8UN77Z4Q2UNERWRQRY4RG3RK6DV7YG0R562HKY2TDQCNWSREKAW7

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> recipient-stanza 0 piv-p256 1mgwOA
        9NGkkBZykDMgw6dndbbjnn7DQBalVV4sVIurWku030Y
        -> recipient-stanza 1 piv-p256 14yi6A AvEp8Oz0cMnXhpXnWM6cwer4nEDHus/AvNp3kYnUH0Qs
        L3ig8s2AqjusH/0lW6ZueSEYhpeV2ofrQpaKP06WI9g
        -> recipient-stanza 1 piv-p256 1mgwOA AoIMpSYaKzGl5IBFaM9AFJXmrseGzTzcQjS9R4kRcjRi
        vm8flaP+4W08S6LwFENwnEKLlpzZ5YqZ3NdpKFo7Vg8
        -> done

        -> ok

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error stanza 0
      aW5jb3JyZWN0IGFyZ3VtZW50IGNvdW50
      -> file-key 1
      AAAAAAAAAAAAAAAAAAAAAg
      -> done

      """, stream.output)
  }

  func testRecipientStanzaInvalidStructure_ArgumentCount() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 piv-p256 1mgwOA
        9NGkkBZykDMgw6dndbbjnn7DQBalVV4sVIurWku030Y
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error stanza 0
      aW5jb3JyZWN0IGFyZ3VtZW50IGNvdW50
      -> done

      """, stream.output)
  }

  func testRecipientStanzaInvalidTag() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 piv-p256 14yi Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error stanza 0
      aW52YWxpZCB0YWc
      -> done

      """, stream.output)
  }

  func testRecipientStanzaInvalidShare() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5Q
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error stanza 0
      aW52YWxpZCBzaGFyZQ
      -> done

      """, stream.output)
  }

  // Same decoded bytes as the valid stanzas, but with non-zero trailing bits in the base64
  func testRecipientStanza_NonCanonicalTag() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 piv-p256 14yi6B Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error stanza 0
      aW52YWxpZCB0YWc
      -> done

      """, stream.output)
  }

  func testRecipientStanza_P256TagV2_NonCanonicalTag() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 p256tagv2 vFa9lB BGx/xD92dCSXrtm3qEw1e8FKm+4e9zWZLlL5uW1CruuhV3J897PNWOvpJ1FDWEeY6VYtgv8GS1Sl/79r71FGUQY
        uXKAlGNO9JsEregaMNsGVX/lfi4/W2DZ/d9KQd/6JVo
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error stanza 0
      aW52YWxpZCB0YWc
      -> done

      """, stream.output)
  }

  func testRecipientStanza_P256TagV2_NonCanonicalShare() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 p256tagv2 vFa9lA BGx/xD92dCSXrtm3qEw1e8FKm+4e9zWZLlL5uW1CruuhV3J897PNWOvpJ1FDWEeY6VYtgv8GS1Sl/79r71FGUQZ
        uXKAlGNO9JsEregaMNsGVX/lfi4/W2DZ/d9KQd/6JVo
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error stanza 0
      aW52YWxpZCBzaGFyZQ
      -> done

      """, stream.output)
  }

  func testRecipientStanzaInvalidBody() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        AAAAAAAAAAAAAAAAAAAAARIiJq2e9+1E+xK92Pvdtw
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> error stanza 0
      aW52YWxpZCBib2R5
      -> done

      """, stream.output)
  }

  func testFailingCryptoOperations() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)

    stream.add(
      input:
        """
        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> add-identity AGE-PLUGIN-SE-1JQDEPT8UN77Z4Q2UNERWRQRY4RG3RK6DV7YG0R562HKY2TDQCNWSREKAW7

        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> recipient-stanza 0 piv-p256 1mgwOA A1x2nUpw2wo/7z0JR5puskK6NuvW5XkQBwkun/T3WC80
        9NGkkBZykDMgw6dndbbjnn7DQBalVV4sVIurWku030Y
        -> done

        -> ok

        -> ok

        -> ok

        """)
    crypto.failingOperations = true
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> msg
      ZHVtbXkgZXJyb3I
      -> msg
      ZHVtbXkgZXJyb3I
      -> done

      """, stream.output)
  }

  func testUnknownStanzas() throws {
    let plugin = Plugin(crypto: crypto, stream: stream)
    stream.add(
      input:
        """
        -> unknown-stanza-1 a bbb c

        -> add-identity AGE-PLUGIN-SE-18YNMANPJKHE2ZAZJHRCKZKFXCT78YYWUTY0F730TMTZFV0CM9YHSRP8GPG

        -> unknown-stanza-2
        9NGkkBZykDMgw6dndbbjnn7DQBalVV4sVIurWku030Y
        -> recipient-stanza 0 piv-p256 14yi6A Az7IeMpB4oX0CHt/Bc9xzk6x1K262zNxoUtfAikZa5T7
        SLgnrcnHLaJHCx+fwSEWWoflDgL91oDGCGNwb2YaT+4
        -> done

        -> ok

        """)
    plugin.runIdentityV1()

    XCTAssertEqual(
      """
      -> file-key 0
      AAAAAAAAAAAAAAAAAAAAAQ
      -> done

      """, stream.output)
  }
}
