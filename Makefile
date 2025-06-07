registry=gitlab.cs.pub.ro:5050/reaact/automotive-comm-setup
img_name=can-container
eth_image="${registry}/eth"
can_image="${registry}/can"

build:
    docker image build -f eth.Dockerfile -t ${eth_image} .
    docker image build -f can.Dockerfile -t ${can_image} .

run:
    docker-compose up

push:
    docker push ${eth_image}
    docker push ${can_image}

clean:
    docker-compose down --rmi local

