import sys

if sys.argv[1:] == ["contact-count"]:
    from . import config, contact
    print(contact.Messages(config.from_env().data_dir).count_new())
elif sys.argv[1:]:
    sys.exit("usage: python -m host [contact-count]")
else:
    from .server import main

    main()
